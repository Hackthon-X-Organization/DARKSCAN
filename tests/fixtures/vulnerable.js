// Intentionally vulnerable JavaScript / TypeScript file used by tests.
// DO NOT COPY INTO A REAL PROJECT.

function search(q) {
    // SQL injection via template literal
    db.query(`SELECT * FROM products WHERE name LIKE '%${q}%'`);
}

function renderUserInput(input) {
    // XSS via innerHTML
    document.getElementById('out').innerHTML = input;
}

function logSecret() {
    const api_key = "sk-1234567890abcdef1234567890abcdef";
    console.log("api_key=" + api_key);
}

function loadRemote(url) {
    // React-style dangerouslySetInnerHTML — written as a plain string so this
    // fixture stays parseable by ESLint (a .js file may not contain raw JSX).
    const jsx = "<div dangerouslySetInnerHTML={{__html: url}} />";
    return jsx;
}

const password = "hardcodedPassword123";
