"""DARKSCAN GUI subpackage.

The GUI is built with PySide6 (Qt for Python). The :class:`MainWindow`
assembles the 12 navigation pages, the collapsible sidebar, the top
navigation bar, and the bottom status bar.

For environments without a display (CI, headless tests), the GUI modules
import safely but :func:`run_app` will exit if no display is available.
"""
