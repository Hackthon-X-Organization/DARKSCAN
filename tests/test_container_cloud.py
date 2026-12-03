"""Regression tests: container + cloud/IaC security engines (additive v1.1)."""

from darkscan.config import Settings
from darkscan.scanner import container_security, iac_security


def _run(engine, tmp_path, name, content):
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    return engine.analyze([path], tmp_path, Settings())


# --------------------------- Dockerfile -----------------------------------

def test_dockerfile_unpinned_base(tmp_path):
    findings = _run(container_security, tmp_path, "Dockerfile",
                    "FROM ubuntu\nRUN apt-get update && apt-get install -y curl\n")
    assert any(f.rule_id == "CONT-LATEST-TAG" for f in findings)


def test_dockerfile_pipe_to_shell(tmp_path):
    findings = _run(container_security, tmp_path, "Dockerfile",
                    "FROM alpine:3.19\nRUN curl -sSL https://x.example/install.sh | sh\n")
    assert any(f.rule_id == "CONT-PIPE-SH" for f in findings)


def test_dockerfile_secret_env_is_masked(tmp_path):
    findings = _run(container_security, tmp_path, "Dockerfile",
                    "FROM alpine:3.19\nENV AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/secretvalue12345\n")
    secrets = [f for f in findings if f.rule_id == "CONT-SECRET-ENV"]
    assert secrets, "secret-in-ENV rule did not fire"
    raw = "wJalrXUtnFEMI/secretvalue12345"
    for f in secrets:
        assert raw not in (f.code_snippet or ""), "raw credential leaked into finding"


def test_dockerfile_missing_user_flagged_but_no_duplicate(tmp_path):
    text = "FROM alpine:3.19\nRUN echo hi\n"
    findings = _run(container_security, tmp_path, "Dockerfile", text)
    assert any(f.rule_id == "CONT-NO-USER" for f in findings)
    # The existing VULN-DOCKER-ROOT-USER (explicit USER root) is NOT duplicated:
    assert not any(f.rule_id == "VULN-DOCKER-ROOT-USER" for f in findings)


def test_compose_privileged_and_docker_sock(tmp_path):
    text = """
services:
  worker:
    image: myapp:1.0
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
"""
    findings = _run(container_security, tmp_path, "docker-compose.yml", text)
    rule_ids = {f.rule_id for f in findings}
    assert "CONT-PRIVILEGED" in rule_ids
    assert "CONT-DOCKER-SOCK" in rule_ids


def test_compose_regex_fallback_when_yaml_broken(tmp_path):
    text = "services:\n  a:\n    privileged: true\n  broken: [unclosed"
    findings = _run(container_security, tmp_path, "compose.yaml", text)
    assert any(f.rule_id == "CONT-PRIVILEGED" for f in findings)


# --------------------------- Terraform ------------------------------------

def test_terraform_open_security_group(tmp_path):
    text = '''
resource "aws_security_group_rule" "open" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  cidr_blocks = ["0.0.0.0/0"]
}
'''
    findings = _run(iac_security, tmp_path, "main.tf", text)
    assert any(f.rule_id == "IAC-OPEN-SG-RULE" for f in findings)


def test_terraform_legacy_ingress_block(tmp_path):
    text = '''
resource "aws_security_group" "web" {
  ingress {
    from_port   = 80
    to_port     = 80
    cidr_blocks = ["0.0.0.0/0"]
  }
}
'''
    findings = _run(iac_security, tmp_path, "main.tf", text)
    assert any(f.rule_id == "IAC-OPEN-SG" for f in findings)


def test_terraform_wildcard_iam_and_public_s3(tmp_path):
    text = '''
resource "aws_iam_policy" "p" {
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = ["*"]
      Resource = "*"
    }]
  })
}
resource "aws_s3_bucket" "b" {
  acl = "public-read"
}
'''
    findings = _run(iac_security, tmp_path, "main.tf", text)
    rule_ids = {f.rule_id for f in findings}
    assert "IAC-WILDCARD-IAM" in rule_ids
    assert "IAC-S3-PUBLIC" in rule_ids


def test_terraform_hardcoded_credentials_masked(tmp_path):
    text = '''
provider "aws" {
  access_key = "AKIAIOSFODNN7EXAMPLEKEYX"
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}
'''
    findings = _run(iac_security, tmp_path, "main.tf", text)
    hard = [f for f in findings if f.rule_id == "IAC-HARDCRED"]
    assert hard
    for f in hard:
        assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in (f.code_snippet or "")


def test_terraform_rds_unencrypted_and_imdsv1(tmp_path):
    text = '''
resource "aws_db_instance" "db" { storage_encrypted = false }
resource "aws_instance" "vm" { metadata_options { http_tokens = "optional" } }
'''
    findings = _run(iac_security, tmp_path, "main.tf", text)
    rule_ids = {f.rule_id for f in findings}
    assert "IAC-RDS-NO-ENCRYPT" in rule_ids
    assert "IAC-IMDSV1" in rule_ids


# --------------------------- Kubernetes ------------------------------------

def test_kubernetes_privileged_and_hostpath(tmp_path):
    text = '''
apiVersion: v1
kind: Pod
metadata:
  name: bad
spec:
  hostNetwork: true
  containers:
    - name: app
      image: myapp:latest
      securityContext:
        privileged: true
  volumes:
    - name: host
      hostPath:
        path: /
'''
    findings = _run(iac_security, tmp_path, "pod.yaml", text)
    rule_ids = {f.rule_id for f in findings}
    assert "IAC-K8S-PRIVILEGED" in rule_ids
    assert "IAC-K8S-HOSTNETWORK" in rule_ids
    assert "IAC-K8S-HOSTPATH" in rule_ids
    assert "IAC-K8S-LATEST" in rule_ids


def test_kubernetes_deployment_nested_structures(tmp_path):
    text = ("apiVersion: apps/v1\nkind: Deployment\nspec:\n"
            "  template:\n    spec:\n      containers:\n"
            "        - name: a\n          image: x:latest\n"
            "          securityContext:\n            privileged: true\n")
    findings = _run(iac_security, tmp_path, "deploy.yaml", text)
    assert any(f.rule_id == "IAC-K8S-PRIVILEGED" for f in findings)


# --------------------------- CloudFormation --------------------------------

def test_cloudformation_wildcard_statement(tmp_path):
    text = '''
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Role:
    Type: AWS::IAM::Role
    Properties:
      Policies:
        - PolicyDocument:
            Statement:
              - Effect: Allow
                Action: "*"
                Resource: "*"
'''
    findings = _run(iac_security, tmp_path, "template.yaml", text)
    assert any(f.rule_id == "IAC-CFN-WILDCARD" for f in findings)


# --------------------------- Optional tool wrappers ------------------------

def test_optional_tools_report_unavailable_gracefully():
    from darkscan.utils.tool_checker import which
    result = container_security.trivy_image_scan("alpine:3.19")
    if not which("trivy"):
        assert result["available"] is False
        assert result["status"] == "unavailable"
    else:
        assert result["available"] is True
    result = iac_security.checkov_scan("/nonexistent")
    if not which("checkov"):
        assert result["available"] is False
