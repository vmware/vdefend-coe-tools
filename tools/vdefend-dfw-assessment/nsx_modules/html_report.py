"""
HTML Report Generator for vDefend DFW Assessment.

This module generates HTML reports based on the Clarity Design System
for both Local Manager and Global Manager deployments.
"""
__version__ = 1.1
__author__ = "Harikrishnan T"

import json
from html import escape as _esc

import pandas
from datetime import datetime


def _js_json(obj):
    """Serialise to JSON safe for embedding inside a <script> block."""
    return (json.dumps(obj)
            .replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026'))


class HTMLReportGenerator:
    """Generate HTML reports for vDefend DFW Assessment."""

    def __init__(self, input_file):
        """
        Initialize HTML Report Generator.

        Args:
            input_file (str): Path to the DFW Assessment Excel file
        """
        self.input_file = input_file
        self.is_lm = False
        self.is_gm = False
        self.sheets_data = {}
        self._detect_deployment_type()
        self._load_data()

    def _detect_deployment_type(self):
        """Detect if this is LM or GM deployment."""
        try:
            sheets = pandas.read_excel(self.input_file, sheet_name=None)
            self.is_gm = "Global Policies" in sheets
            self.is_lm = "Security Policies" in sheets
        except Exception:
            self.is_lm = True

    def _load_data(self):
        """Load all relevant sheets from the Excel file."""
        try:
            # Load General sheet (always present)
            # Try to load with default header first
            general_df = pandas.read_excel(self.input_file, sheet_name="General")
            
            # Check if it has 'Item' and 'Value' columns (new format)
            if 'Item' not in general_df.columns or 'Value' not in general_df.columns:
                # Old format: no headers, first column is item, second is value
                general_df = pandas.read_excel(self.input_file, sheet_name="General", header=None)
                general_df.columns = ['Item', 'Value']
            
            self.sheets_data['General'] = general_df

            if self.is_lm:
                # Load LM-specific sheets
                sheet_names = [
                    "Security Policies", "Security Groups", "Security Services",
                    "Inventory VMs", "Transport Hosts", "Capacity Usage",
                    "Tags", "Exclude List", "Non-Compliance Report", "VM Rule Stats"
                ]
            else:
                # Load GM-specific sheets
                sheet_names = [
                    "Global Policies", "Global Groups", "Security Services",
                    "Federation Sites", "Federation Domains", "Global Exclude List"
                ]

            for sheet_name in sheet_names:
                try:
                    self.sheets_data[sheet_name] = pandas.read_excel(
                        self.input_file, sheet_name=sheet_name)
                except Exception:
                    # Sheet might not exist
                    pass

            # Load assessment data from CSV files
            self.assessment_data = {}
            assessment_files = {
                'AS01': 'AS01-vDefend_groups_IPbased.csv',
                'AS02': 'AS02-vDefend_groups_empty.csv',
                'AS03': 'AS03-vDefend_groups_non-tag-based.csv',
                'AS04': 'AS04-vDefend_groups_nested.csv',
                'AS05': 'AS05-vDefend_groups_notusedin_DFW_GFW.csv',
                'AS06': 'AS06-vDefend_groups_similar_effective_members.csv',
                'AS07': 'AS07-vDefend_groups_only_static_membership.csv',
                'AS08': 'AS08-vDefend_VMs_without_membership.csv',
                'AS09': 'AS09-vDefend_VMs_without_tags.csv',
                'AS10': 'AS10-vDefend_Rules_with_Zero_Hits.csv',
                'AS11': 'AS11-vDefend_Policies_Stateless.csv',
                'AS12': 'AS12-vDefend_groups_vm_mapping.csv',
            }

            for assessment_id, filename in assessment_files.items():
                try:
                    self.assessment_data[assessment_id] = pandas.read_csv(
                        f"./Artifacts_Assessment/{filename}", na_filter=False)
                except Exception:
                    # Assessment file might not exist
                    pass
        except Exception as e:
            print(f"Warning: Could not load data from Excel file: {e}")

    def _get_html_header(self, title="VMware vDefend Assessment Report"):
        """Generate HTML header with Clarity CSS."""
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{title}</title>
    <style>
        /* Clarity Design System inspired styles */
        :root {{
            --clr-global-app-background: #fafafa;
            --clr-header-bg-color: #00364d;
            --clr-header-font-color: #fafafa;
            --clr-nav-active-box-shadow-color: #0072a3;
        }}
        
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: var(--clr-global-app-background);
            color: #666666;
            font-size: 14px;
            line-height: 1.6;
        }}
        
        .main-container {{
            display: flex;
            flex-direction: column;
            min-height: 100vh;
        }}
        
        header {{
            background-color: var(--clr-header-bg-color);
            color: var(--clr-header-font-color);
            padding: 1rem 2rem;
            display: flex;
            align-items: center;
            gap: 1.5rem;
        }}
        
        header .logo {{
            height: 60px;
            width: auto;
        }}
        
        header .title {{
            font-size: 1.5rem;
            font-weight: 400;
        }}
        
        .nav {{
            background: white;
            box-shadow: 0 -1px 0 #cccccc inset;
            display: flex;
            list-style: none;
            padding: 0 2rem;
        }}
        
        .nav-item {{
            padding: 0.8rem 1rem;
            cursor: pointer;
            border-bottom: 3px solid transparent;
        }}
        
        .nav-item.active {{
            border-bottom-color: var(--clr-nav-active-box-shadow-color);
            color: black;
        }}
        
        .nav-item:hover {{
            border-bottom-color: var(--clr-nav-active-box-shadow-color);
        }}
        
        .content-area {{
            padding: 2rem;
            max-width: 3500px;
            margin: 0 auto;
            width: 100%;
        }}
        
        .tab-content {{
            display: none;
        }}
        
        .tab-content.active {{
            display: block;
        }}
        
        h2 {{
            color: black;
            font-size: 1.8rem;
            margin: 2rem 0 1rem 0;
            font-weight: 300;
        }}
        
        h3 {{
            color: black;
            font-size: 1.4rem;
            margin: 1.5rem 0 0.8rem 0;
            font-weight: 400;
        }}
        
        .summary-card {{
            background: white;
            border: 1px solid #cccccc;
            border-radius: 4px;
            padding: 1.5rem;
            margin: 1rem 0;
            box-shadow: 0 1px 3px rgba(0,0,0,0.1);
        }}
        
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 1rem;
            margin: 1rem 0;
        }}
        
        .stat-box {{
            background: white;
            border: 1px solid #e8e8e8;
            border-radius: 4px;
            padding: 1rem;
            text-align: center;
        }}
        
        .stat-value {{
            font-size: 2rem;
            font-weight: 600;
            color: #0072a3;
        }}
        
        .stat-label {{
            font-size: 0.9rem;
            color: #666666;
            margin-top: 0.5rem;
        }}
        
        .alert {{
            padding: 1rem;
            border-radius: 4px;
            margin: 1rem 0;
            border-left: 4px solid;
        }}
        
        .alert-info {{ background: #e1f5fe; border-color: #0072a3; }}
        .alert-warning {{ background: #fff3e0; border-color: #ff9800; }}
        .alert-danger {{ background: #ffebee; border-color: #f44336; }}
        .alert-success {{ background: #e8f5e9; border-color: #4caf50; }}
        
        table {{
            width: 100%;
            border-collapse: separate;
            border-spacing: 0;
            border: 1px solid #cccccc;
            border-radius: 4px;
            margin: 1rem 0;
            background: white;
        }}
        
        th {{
            background: #fafafa;
            color: #666666;
            font-weight: 600;
            text-align: left;
            padding: 0.8rem;
            border-bottom: 1px solid #cccccc;
        }}
        
        td {{
            overflow: visible;
            white-space: normal;
            padding: 0.8rem;
            border-bottom: 1px solid #e8e8e8;
        }}
        
        tr:last-child td {{
            border-bottom: none;
        }}
        
        .badge {{
            display: inline-block;
            padding: 0.25rem 0.6rem;
            border-radius: 12px;
            font-size: 0.85rem;
            font-weight: 500;
        }}
        
        .badge-success {{ background: #4caf50; color: white; }}
        .badge-warning {{ background: #ff9800; color: white; }}
        .badge-danger {{ background: #f44336; color: white; }}
        .badge-info {{ background: #0072a3; color: white; }}
        
        .table-container {{
            overflow-x: auto;
            overflow-y: auto;
            max-height: 800px;
            margin: 1rem 0;
        }}
        
        .data-table {{
            font-size: 0.9rem;
        }}
        
        .data-table th {{
            position: sticky;
            top: 0;
            background: #fafafa;
            z-index: 10;
        }}
        
        .filter-box {{
            margin: 1rem 0;
            padding: 1rem;
            background: white;
            border: 1px solid #e8e8e8;
            border-radius: 4px;
        }}
        
        .filter-box input {{
            padding: 0.5rem;
            border: 1px solid #cccccc;
            border-radius: 4px;
            width: 100%;
            max-width: 400px;
        }}
        
        .metric-row {{
            display: flex;
            justify-content: space-between;
            padding: 0.5rem 0;
            border-bottom: 1px solid #e8e8e8;
        }}
        
        .metric-row:last-child {{
            border-bottom: none;
        }}
        
        .metric-label {{
            font-weight: 500;
            color: #666666;
        }}
        
        .metric-value {{
            color: #0072a3;
            font-weight: 600;
        }}
        
        .section-card {{
            background: white;
            border: 1px solid #cccccc;
            border-radius: 4px;
            padding: 1.5rem;
            margin: 1rem 0;
        }}
        
        .truncate {{
            max-width: 300px;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }}
        
        .text-center {{
            text-align: center;
        }}
        
        .text-right {{
            text-align: right;
        }}
        
        tr:hover {{
            background-color: #f5f5f5;
        }}
        
        .search-container {{
            margin: 1rem 0;
            display: flex;
            align-items: center;
            gap: 1rem;
        }}
        
        .search-input {{
            padding: 0.5rem 1rem;
            border: 1px solid #cccccc;
            border-radius: 4px;
            font-size: 0.9rem;
            width: 300px;
            max-width: 100%;
        }}
        
        .search-input:focus {{
            outline: none;
            border-color: #0072a3;
            box-shadow: 0 0 0 2px rgba(0, 114, 163, 0.1);
        }}
        
        .search-results {{
            color: #666666;
            font-size: 0.9rem;
        }}
        
        .no-results {{
            padding: 2rem;
            text-align: center;
            color: #666666;
            font-style: italic;
        }}
        
        .sortable {{
            cursor: pointer;
            user-select: none;
            position: relative;
            padding-right: 1.5rem !important;
        }}
        
        .sortable:hover {{
            background-color: #e8e8e8;
        }}
        
        .sortable::after {{
            content: '⇅';
            position: absolute;
            right: 0.5rem;
            opacity: 0.3;
        }}
        
        .sortable.sort-asc::after {{
            content: '↑';
            opacity: 1;
        }}
        
        .sortable.sort-desc::after {{
            content: '↓';
            opacity: 1;
        }}
        
        .assessment-section {{
            margin: 1.5rem 0;
            border: 1px solid #e8e8e8;
            border-radius: 4px;
            overflow: hidden;
        }}
        
        .assessment-header {{
            background: #f5f5f5;
            padding: 1rem 1.5rem;
            cursor: pointer;
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid #e8e8e8;
        }}
        
        .assessment-header:hover {{
            background: #eeeeee;
        }}
        
        .assessment-title {{
            font-weight: 600;
            color: #333333;
        }}
        
        .assessment-count {{
            background: #0072a3;
            color: white;
            padding: 0.25rem 0.6rem;
            border-radius: 12px;
            font-size: 0.85rem;
        }}
        
        .assessment-content {{
            padding: 1.5rem;
            display: none;
        }}
        
        .assessment-content.active {{
            display: block;
        }}
        
        .assessment-description {{
            color: #666666;
            margin-bottom: 1rem;
            font-style: italic;
        }}
        
        .toggle-icon {{
            transition: transform 0.3s;
        }}
        
        .toggle-icon.active {{
            transform: rotate(180deg);
        }}
        
        .chart-container {{
            background: white;
            border: 1px solid #cccccc;
            border-radius: 4px;
            padding: 1.5rem;
            margin: 1rem 0;
        }}
        
        .chart-row {{
            display: flex;
            gap: 2rem;
            flex-wrap: wrap;
        }}
        
        .chart-box {{
            flex: 1;
            min-width: 300px;
        }}
        
        .bar-graph {{
            margin-top: 1rem;
        }}
        
        .bar-item {{
            margin-bottom: 1rem;
        }}
        
        .bar-label {{
            display: flex;
            justify-content: space-between;
            margin-bottom: 0.3rem;
            font-size: 0.9rem;
        }}
        
        .bar-label-text {{
            font-weight: 500;
            color: #333333;
        }}
        
        .bar-label-value {{
            color: #0072a3;
            font-weight: 600;
        }}
        
        .bar-background {{
            background: #e8e8e8;
            height: 24px;
            border-radius: 4px;
            overflow: hidden;
        }}
        
        .bar-fill {{
            height: 100%;
            background: linear-gradient(90deg, #0072a3, #00a3e0);
            transition: width 0.5s ease;
            display: flex;
            align-items: center;
            justify-content: flex-end;
            padding-right: 0.5rem;
            color: white;
            font-size: 0.85rem;
            font-weight: 600;
        }}
    </style>
</head>
<body>
    <div class="main-container">
        <header>
            <cds-icon shape="vm-bug">
                <img height="36px" width="36px" src="data:image/svg+xml;base64,PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0idXRmLTgiPz4KPCEtLSBHZW5lcmF0b3I6IEFkb2JlIElsbHVzdHJhdG9yIDI2LjIuMSwgU1ZHIEV4cG9ydCBQbHVnLUluIC4gU1ZHIFZlcnNpb246IDYuMDAgQnVpbGQgMCkgIC0tPgo8c3ZnIHZlcnNpb249IjEuMSIgaWQ9IkxheWVyXzEiIHhtbG5zPSJodHRwOi8vd3d3LnczLm9yZy8yMDAwL3N2ZyIgeG1sbnM6eGxpbms9Imh0dHA6Ly93d3cudzMub3JnLzE5OTkveGxpbmsiIHg9IjBweCIgeT0iMHB4IgoJIHZpZXdCb3g9IjAgMCAzNiAzNiIgc3R5bGU9ImVuYWJsZS1iYWNrZ3JvdW5kOm5ldyAwIDAgMzYgMzY7IiB4bWw6c3BhY2U9InByZXNlcnZlIj4KPHN0eWxlIHR5cGU9InRleHQvY3NzIj4KCS5zdDB7ZmlsbDojMDA5MURBO30KCS5zdDF7ZmlsbDojMUQ0MjhBO30KCS5zdDJ7ZmlsbDojMDBDMUQ1O30KPC9zdHlsZT4KPHBhdGggY2xhc3M9InN0MCIgZD0iTTI4LjIsMzAuNGMtMC4zLDAtMC41LTAuMi0wLjYtMC40Yy0wLjItMC40LDAtMC44LDAuMy0wLjljMy45LTEuOCw2LjQtNS43LDYuNC05LjljMC0yLjMtMC43LTQuNC0yLTYuMwoJYy0xLjMtMS44LTMtMy4yLTUuMS00Yy0wLjQtMC4xLTAuNi0wLjYtMC40LTAuOWMwLjEtMC40LDAuNi0wLjYsMC45LTAuNGMyLjMsMC45LDQuMywyLjQsNS44LDQuNWMxLjUsMi4xLDIuMyw0LjUsMi4zLDcuMQoJYzAsNC44LTIuOCw5LjItNy4yLDExLjJDMjguNCwzMC40LDI4LjMsMzAuNCwyOC4yLDMwLjR6Ii8+CjxwYXRoIGNsYXNzPSJzdDEiIGQ9Ik0yMy4yLDExLjNjLTAuMSwwLTAuMiwwLTAuMywwYy0wLjUtMS44LTEuNi0zLjMtMy4xLTQuNWMtMS43LTEuMy0zLjctMi01LjgtMmMtNS4xLDAtOS4zLDQuMS05LjMsOS4yCgljMCwwLDAsMC4xLDAsMC4xYy0zLjUsMS4xLTUuNCw0LjktNC4zLDguNGMwLjYsMS44LDEuOSwzLjMsMy43LDQuMXYtMS42Yy0yLjUtMS41LTMuNC00LjctMS45LTcuMmMwLjctMS4zLDItMi4yLDMuNC0yLjVsMC42LTAuMQoJbDAtMC42YzAtMC4yLDAtMC40LDAtMC42YzAtNC4zLDMuNS03LjcsNy44LTcuN2MzLjYsMCw2LjgsMi41LDcuNiw2bDAuMSwwLjZsMC42LTAuMWMwLjIsMCwwLjUsMCwwLjcsMGMzLjYsMCw2LjUsMi45LDYuNSw2LjUKCWMwLDEuOS0wLjgsMy43LTIuMiw0Ljl2MS44YzIuMy0xLjQsMy43LTMuOSwzLjctNi42QzMxLjEsMTQuOCwyNy41LDExLjMsMjMuMiwxMS4zeiIvPgo8cGF0aCBjbGFzcz0ic3QyIiBkPSJNMS4yLDEyLjJjMCwwLTAuMSwwLTAuMSwwYy0wLjQtMC4xLTAuNi0wLjQtMC42LTAuOEMxLjcsNC45LDcuNCwwLjIsMTQsMC4yYzMuMSwwLDYuMiwxLjEsOC42LDMKCWMwLjksMC43LDEuNiwxLjUsMi4zLDIuM2MwLjIsMC4zLDAuMiwwLjgtMC4xLDFjLTAuMywwLjItMC44LDAuMi0xLTAuMWMtMC42LTAuOC0xLjMtMS41LTItMi4xYy0yLjItMS44LTUtMi43LTcuOC0yLjcKCWMtNiwwLTExLjEsNC4yLTEyLjIsMTBDMS44LDEyLDEuNSwxMi4yLDEuMiwxMi4yeiBNMTguMywxOGMtMC40LDAtMC43LDAuMy0wLjgsMC43YzAsMC40LDAuMywwLjcsMC43LDAuOGMwLDAsMCwwLDAuMSwwaDMuOQoJbC04LjUsOC4xYy0wLjMsMC4zLTAuMywwLjcsMCwxYzAuMywwLjMsMC43LDAuMywxLDBsOC41LTh2My45YzAsMC40LDAuNCwwLjcsMC44LDAuN2MwLjQsMCwwLjctMC4zLDAuNy0wLjdWMThMMTguMywxOEwxOC4zLDE4egoJIE0xNC43LDIzLjFWMThIOS42Yy0wLjQsMC0wLjcsMC40LTAuNywwLjhjMCwwLjQsMC4zLDAuNywwLjcsMC43aDIuNkw3LDI0LjJjLTAuMywwLjMtMC4zLDAuNywwLDFjMC4zLDAuMywwLjcsMC4zLDEsMGw1LjItNC44djIuNwoJYzAsMC40LDAuNCwwLjcsMC44LDAuN0MxNC40LDIzLjgsMTQuNywyMy41LDE0LjcsMjMuMUwxNC43LDIzLjF6IE0xOC44LDI4LjZjMCwwLjQsMC4zLDAuNywwLjcsMC43aDIuN2wtNC43LDUuMQoJYy0wLjMsMC4zLTAuMywwLjcsMCwxYzAuMywwLjMsMC43LDAuMywxLDBjMCwwLDAsMCwwLjEtMC4xbDQuNi01VjMzYzAsMC40LDAuMywwLjcsMC43LDAuOGMwLjQsMCwwLjctMC4zLDAuOC0wLjdjMCwwLDAsMCwwLTAuMQoJdi01LjFoLTUuMUMxOS4xLDI3LjksMTguOCwyOC4yLDE4LjgsMjguNkwxOC44LDI4LjZ6Ii8+Cjwvc3ZnPgo=" alt="VMware Cloud Foundation">
            </cds-icon>
            <span class="title">VMware vDefend Assessment Report</span>
        </header>
"""

    def _get_html_footer(self):
        """
        Generate HTML footer with JavaScript.

        Returns:
            str: HTML footer with interactive JavaScript
        """
        return """
    </div>
    <script>
        function escapeHtml(value) {
            return String(value)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        }

        function showTab(tabName) {
            // Hide all tabs
            document.querySelectorAll('.tab-content').forEach(tab => {
                tab.classList.remove('active');
            });
            // Remove active class from all nav items
            document.querySelectorAll('.nav-item').forEach(item => {
                item.classList.remove('active');
            });
            // Show selected tab
            document.getElementById(tabName).classList.add('active');
            // Add active class to clicked nav item
            event.target.classList.add('active');
        }
        
        // Enhanced table sorting with visual indicators
        function sortTableByColumn(tableId, columnIndex) {
            const table = document.getElementById(tableId);
            if (!table) return;
            
            const tbody = table.querySelector('tbody');
            const rows = Array.from(tbody.querySelectorAll('tr'));
            const header = table.querySelectorAll('th')[columnIndex];
            
            // Remove sort classes from all headers
            table.querySelectorAll('th').forEach(th => {
                th.classList.remove('sort-asc', 'sort-desc');
            });
            
            // Determine sort direction
            const currentDir = table.dataset.sortDir || '';
            const currentCol = table.dataset.sortCol || '';
            let newDir = 'asc';
            
            if (currentCol === columnIndex.toString() && currentDir === 'asc') {
                newDir = 'desc';
            }
            
            table.dataset.sortDir = newDir;
            table.dataset.sortCol = columnIndex.toString();
            
            // Add sort class to current header
            header.classList.add(newDir === 'asc' ? 'sort-asc' : 'sort-desc');
            
            // Sort rows
            rows.sort((a, b) => {
                const aVal = a.cells[columnIndex].textContent.trim();
                const bVal = b.cells[columnIndex].textContent.trim();
                
                // Try numeric comparison first
                const aNum = parseFloat(aVal.replace(/,/g, ''));
                const bNum = parseFloat(bVal.replace(/,/g, ''));
                
                if (!isNaN(aNum) && !isNaN(bNum)) {
                    return newDir === 'asc' ? aNum - bNum : bNum - aNum;
                }
                
                // String comparison
                return newDir === 'asc' ? 
                    aVal.localeCompare(bVal) : 
                    bVal.localeCompare(aVal);
            });
            
            // Re-append sorted rows
            rows.forEach(row => tbody.appendChild(row));
        }
        
        // Enhanced table filtering with result count
        let searchTimeout;
        function filterTableWithResults(input, tableId) {
            clearTimeout(searchTimeout);
            searchTimeout = setTimeout(() => {
                const table = document.getElementById(tableId);
                const resultsSpan = document.getElementById('results-' + tableId);
                
                if (!table) return;
                
                const filter = input.value.toLowerCase();
                const rows = table.querySelectorAll('tbody tr');
                let visibleCount = 0;
                
                rows.forEach(row => {
                    const text = row.textContent.toLowerCase();
                    const matches = text.includes(filter);
                    row.style.display = matches ? '' : 'none';
                    if (matches) visibleCount++;
                });
                
                // Update results count
                if (resultsSpan) {
                    if (filter) {
                        resultsSpan.textContent = `Showing ${visibleCount} of ${rows.length} rows`;
                    } else {
                        resultsSpan.textContent = '';
                    }
                }
            }, 300); // Debounce for 300ms
        }
        
        // Toggle assessment section
        function toggleAssessment(assessmentId) {
            const content = document.getElementById('content-' + assessmentId);
            const icon = document.getElementById('icon-' + assessmentId);
            
            if (content && icon) {
                content.classList.toggle('active');
                icon.classList.toggle('active');
            }
        }
        
        // Generate pie chart for member types
        function generateMemberTypePieChart(data) {
            const canvas = document.getElementById('memberTypeChart');
            if (!canvas) return;
            
            const ctx = canvas.getContext('2d');
            const centerX = canvas.width / 2;
            const centerY = canvas.height / 2;
            const radius = Math.min(centerX, centerY) - 10;
            
            // Colors for each member type
            const colors = ['#0072a3', '#00a3e0', '#4caf50', '#ff9800', '#f44336', '#9c27b0'];
            
            // Calculate total and angles
            let total = 0;
            for (let key in data) {
                total += data[key];
            }
            
            let currentAngle = -Math.PI / 2; // Start at top
            let colorIndex = 0;
            const legend = document.getElementById('chartLegend');
            if (legend) {
                legend.innerHTML = '<div style="display: flex; flex-direction: column; gap: 0.5rem;">';
            }
            
            // Draw pie slices
            for (let key in data) {
                const sliceAngle = (data[key] / total) * 2 * Math.PI;
                const percentage = ((data[key] / total) * 100).toFixed(1);
                
                // Draw slice
                ctx.fillStyle = colors[colorIndex % colors.length];
                ctx.beginPath();
                ctx.moveTo(centerX, centerY);
                ctx.arc(centerX, centerY, radius, currentAngle, currentAngle + sliceAngle);
                ctx.closePath();
                ctx.fill();
                
                // Draw border
                ctx.strokeStyle = '#ffffff';
                ctx.lineWidth = 2;
                ctx.stroke();
                
                // Add to legend
                if (legend) {
                    legend.innerHTML += `
                        <div style="display: flex; align-items: center; gap: 0.5rem;">
                            <div style="width: 20px; height: 20px; background: ${colors[colorIndex % colors.length]}; border-radius: 3px;"></div>
                            <span><strong>${escapeHtml(key)}:</strong> ${data[key]} (${percentage}%)</span>
                        </div>
                    `;
                }
                
                currentAngle += sliceAngle;
                colorIndex++;
            }
            
            if (legend) {
                legend.innerHTML += '</div>';
            }
        }
        
        // Navigate to tab and scroll to element
        function navigateToTab(tabName, elementId) {
            // Switch to tab
            document.querySelectorAll('.tab-content').forEach(tab => {
                tab.classList.remove('active');
            });
            document.querySelectorAll('.nav-item').forEach(item => {
                item.classList.remove('active');
            });
            
            const targetTab = document.getElementById(tabName);
            if (targetTab) {
                targetTab.classList.add('active');
            }
            
            // Update nav item
            const navItems = document.querySelectorAll('.nav-item');
            navItems.forEach(item => {
                if (item.textContent.toLowerCase().includes(tabName.replace('-', ' '))) {
                    item.classList.add('active');
                }
            });
            
            // Scroll to element after a short delay to ensure tab is rendered
            setTimeout(() => {
                const element = document.getElementById(elementId);
                if (element) {
                    element.scrollIntoView({ behavior: 'smooth', block: 'start' });
                }
            }, 100);
        }
        
        // Generate pie chart for action types
        function generateActionTypePieChart(data) {
            const canvas = document.getElementById('actionTypeChart');
            if (!canvas) return;
            
            const ctx = canvas.getContext('2d');
            const centerX = canvas.width / 2;
            const centerY = canvas.height / 2;
            const radius = Math.min(centerX, centerY) - 10;
            
            // Colors for each action type
            const colors = {
                'ALLOW': '#4caf50',
                'DROP': '#f44336',
                'REJECT': '#ff9800',
                'JUMP_TO_APPLICATION': '#9c27b0'
            };
            
            // Calculate total and angles
            let total = 0;
            for (let key in data) {
                total += data[key];
            }
            
            let currentAngle = -Math.PI / 2; // Start at top
            const legend = document.getElementById('actionChartLegend');
            if (legend) {
                legend.innerHTML = '<div style="display: flex; flex-direction: column; gap: 0.5rem;">';
            }
            
            // Draw pie slices
            for (let key in data) {
                const sliceAngle = (data[key] / total) * 2 * Math.PI;
                const percentage = ((data[key] / total) * 100).toFixed(1);
                
                // Draw slice
                ctx.fillStyle = colors[key] || '#0072a3';
                ctx.beginPath();
                ctx.moveTo(centerX, centerY);
                ctx.arc(centerX, centerY, radius, currentAngle, currentAngle + sliceAngle);
                ctx.closePath();
                ctx.fill();
                
                // Draw border
                ctx.strokeStyle = '#ffffff';
                ctx.lineWidth = 2;
                ctx.stroke();
                
                // Add to legend
                if (legend) {
                    legend.innerHTML += `
                        <div style="display: flex; align-items: center; gap: 0.5rem;">
                            <div style="width: 20px; height: 20px; background: ${colors[key] || '#0072a3'}; border-radius: 3px;"></div>
                            <span><strong>${escapeHtml(key)}:</strong> ${data[key]} (${percentage}%)</span>
                        </div>
                    `;
                }
                
                currentAngle += sliceAngle;
            }
            
            if (legend) {
                legend.innerHTML += '</div>';
            }
        }
        
        // Initialize on page load
        document.addEventListener('DOMContentLoaded', function() {
            console.log('vDefend Assessment Report loaded successfully');
            
            // Generate member type pie chart if data exists
            const chartCanvas = document.getElementById('memberTypeChart');
            if (chartCanvas) {
                // Data will be injected by Python
                const memberTypeData = window.memberTypeData || {};
                if (Object.keys(memberTypeData).length > 0) {
                    generateMemberTypePieChart(memberTypeData);
                }
            }
            
            // Generate action type pie chart if data exists
            const actionCanvas = document.getElementById('actionTypeChart');
            if (actionCanvas) {
                const actionTypeData = window.actionTypeData || {};
                if (Object.keys(actionTypeData).length > 0) {
                    generateActionTypePieChart(actionTypeData);
                }
            }
        });
    </script>
</body>
</html>
"""

    def _generate_summary_stats(self, df_general):
        """
        Generate summary statistics section.

        Args:
            df_general (pandas.DataFrame): General sheet dataframe

        Returns:
            str: HTML string with summary statistics
        """
        # Extract key metrics from General sheet first
        summary_items = {}
        if 'Item' in df_general.columns and 'Value' in df_general.columns:
            for _, row in df_general.iterrows():
                summary_items[row['Item']] = row['Value']
        
        # Add NSX Manager Info section at the top
        html = '<div class="summary-card"><h3>NSX Manager Information</h3>'
        html += '<div class="metric-row">'
        html += '<span class="metric-label">IP / FQDN:</span>'
        # Support both old format "IP / FQDN" and new format "Connected NSX Manager"
        ip_fqdn = summary_items.get("IP / FQDN", summary_items.get("Connected NSX Manager", "N/A"))
        html += f'<span class="metric-value">{_esc(str(ip_fqdn))}</span>'
        html += '</div>'
        html += '<div class="metric-row">'
        html += '<span class="metric-label">NSX Version:</span>'
        html += f'<span class="metric-value">{_esc(str(summary_items.get("NSX Version", "N/A")))}</span>'
        html += '</div>'
        html += '<div class="metric-row">'
        html += '<span class="metric-label">NSX Form Factor:</span>'
        html += f'<span class="metric-value">{_esc(str(summary_items.get("NSX Form factor", "N/A")))}</span>'
        html += '</div></div>'
        
        html += '<div class="summary-card"><h3>Assessment Summary</h3><div class="summary-grid">'

        # Extract key metrics from General sheet or calculate from data
        try:

            # Define metrics to display and calculate if not in General sheet
            if self.is_lm:
                metrics = [
                    ("Total Security Groups",
                     summary_items.get("Total Security Groups",
                                       str(len(self.sheets_data.get('Security Groups', pandas.DataFrame()))) if 'Security Groups' in self.sheets_data else "N/A")),
                    ("Total Security Policies",
                     summary_items.get("Total Security Policies",
                                       str(self.sheets_data.get('Security Policies', pandas.DataFrame())['Policy'].nunique()) if 'Security Policies' in self.sheets_data and 'Policy' in self.sheets_data['Security Policies'].columns else "N/A")),
                    ("Total DFW Rules",
                     summary_items.get("Total DFW Rules",
                                       str(len(self.sheets_data.get('Security Policies', pandas.DataFrame()))) if 'Security Policies' in self.sheets_data else "N/A")),
                    ("Total VMs in Inventory",
                     summary_items.get("Total VMs in Inventory",
                                       str(len(self.sheets_data.get('Inventory VMs', pandas.DataFrame()))) if 'Inventory VMs' in self.sheets_data else "N/A")),
                    ("Total Transport Hosts",
                     summary_items.get("Total Transport Hosts",
                                       str(len(self.sheets_data.get('Transport Hosts', pandas.DataFrame()))) if 'Transport Hosts' in self.sheets_data else "N/A")),
                    ("Total Security Tags",
                     summary_items.get("Total Tags",
                                       str(len(self.sheets_data.get('Tags', pandas.DataFrame()))) if 'Tags' in self.sheets_data else "N/A")),
                    ("Total Services",
                     summary_items.get("Total Services",
                                       str(len(self.sheets_data.get('Security Services', pandas.DataFrame()))) if 'Security Services' in self.sheets_data else "N/A")),
                ]
            else:
                metrics = [
                    ("Total Global Groups",
                     summary_items.get("Total Global Groups",
                                       str(len(self.sheets_data.get('Global Groups', pandas.DataFrame()))) if 'Global Groups' in self.sheets_data else "N/A")),
                    ("Total Global Policies",
                     summary_items.get("Total Global Policies",
                                       str(self.sheets_data.get('Global Policies', pandas.DataFrame())['Policy'].nunique()) if 'Global Policies' in self.sheets_data and 'Policy' in self.sheets_data['Global Policies'].columns else "N/A")),
                    ("Total Global Rules",
                     summary_items.get("Total Global Rules",
                                       str(len(self.sheets_data.get('Global Policies', pandas.DataFrame()))) if 'Global Policies' in self.sheets_data else "N/A")),
                    ("Total Federation Sites",
                     summary_items.get("Total Federation Sites",
                                       str(len(self.sheets_data.get('Federation Sites', pandas.DataFrame()))) if 'Federation Sites' in self.sheets_data else "N/A")),
                    ("Total Federation Domains",
                     summary_items.get("Total Federation Domains",
                                       str(len(self.sheets_data.get('Federation Domains', pandas.DataFrame()))) if 'Federation Domains' in self.sheets_data else "N/A")),
                    ("Total Services",
                     summary_items.get("Total Services",
                                       str(len(self.sheets_data.get('Security Services', pandas.DataFrame()))) if 'Security Services' in self.sheets_data else "N/A")),
                ]

            # Define hyperlink mappings for LM
            hyperlink_map_lm = {
                "Total Security Groups": ("groups", "groups-table"),
                "Total Security Policies": ("policies", "policies-table"),
                "Total DFW Rules": ("policies", "policies-table"),
                "Total VMs in Inventory": ("vm-inventory", "vm-inventory-table"),
                "Total Transport Hosts": ("infrastructure", "hosts-table"),
                "Total Security Tags": ("tags", "tags-table")
            }

            # Define hyperlink mappings for GM
            hyperlink_map_gm = {
                "Total Global Groups": ("global-groups", "groups-table"),
                "Total Global Policies": ("global-policies", "policies-table"),
                "Total Global Rules": ("global-policies", "policies-table"),
                "Total Federation Sites": ("federation", "sites-table"),
                "Total Federation Domains": ("federation", "domains-table")
            }

            hyperlink_map = hyperlink_map_gm if self.is_gm else hyperlink_map_lm

            for label, value in metrics:
                if label in hyperlink_map:
                    tab_name, element_id = hyperlink_map[label]
                    html += f'<div class="stat-box" style="cursor: pointer;" onclick="navigateToTab(\'{tab_name}\', \'{element_id}\')"><div class="stat-value" style="color: #0072a3; text-decoration: underline;">{value}</div><div class="stat-label">{label}</div></div>'
                else:
                    html += f'<div class="stat-box"><div class="stat-value">{value}</div><div class="stat-label">{label}</div></div>'
        except Exception:
            pass

        html += '</div></div>'
        return html

    def _generate_general_info(self, df_general):
        """
        Generate assessment findings section with object counts.

        Args:
            df_general (pandas.DataFrame): General sheet dataframe

        Returns:
            str: HTML string with assessment findings
        """
        html = '<div class="section-card"><h3>Assessment Findings</h3>'
        html += '<p>Summary of assessment findings across all categories. Click on the Assessments tab for detailed analysis.</p>'

        # Define assessment metadata
        assessment_metadata = {
            'AS01': 'Groups with IP-Based Membership',
            'AS02': 'Empty Security Groups',
            'AS03': 'Non-Tag-Based Groups',
            'AS04': 'Nested Security Groups',
            'AS05': 'Unused Security Groups',
            'AS06': 'Groups with Similar Members',
            'AS07': 'Groups with Static Membership Only',
            'AS08': 'VMs Without Group Membership',
            'AS09': 'VMs Without Tags',
            'AS10': 'Rules with Zero Hits',
            'AS11': 'Stateless Policies',
            'AS12': 'IP-to-VM Mapping'
        }

        # Get counts from assessment data
        html += '<div class="summary-grid">'

        for assessment_id, assessment_name in assessment_metadata.items():
            count = 0
            if assessment_id in self.assessment_data:
                count = len(self.assessment_data[assessment_id])

            # Skip AS08-AS12 for GM deployments
            if self.is_gm and assessment_id in ['AS08', 'AS09', 'AS10', 'AS11', 'AS12']:
                continue

            html += f'<div class="stat-box" style="cursor: pointer;" onclick="navigateToTab(\'assessments\', \'content-{assessment_id}\')">'
            html += f'<div class="stat-value" style="color: #0072a3; text-decoration: underline;">{count}</div>'
            html += f'<div class="stat-label">{assessment_id}: {assessment_name}</div>'
            html += '</div>'

        html += '</div></div>'
        return html

    def _generate_data_table(self, df, table_id, max_rows=10000, columns_to_show=None):
        """
        Generate an HTML table from a DataFrame.

        Args:
            df (pandas.DataFrame): DataFrame to convert to HTML
            table_id (str): Unique ID for the table
            max_rows (int): Maximum number of rows to display
            columns_to_show (list): List of column names to display (None = all)

        Returns:
            str: HTML string with table
        """
        if df is None or df.empty:
            return '<div class="alert alert-info">No data available</div>'

        # Filter columns if specified
        if columns_to_show:
            df = df[[col for col in columns_to_show if col in df.columns]]

        # Limit rows
        total_rows = len(df)
        df_display = df.head(max_rows)

        html = '<div class="table-container">'

        # Add search box
        html += '<div class="search-container">'
        html += f'<input type="text" class="search-input" id="search-{table_id}" placeholder="Search table..." onkeyup="filterTableWithResults(this, \'{table_id}\')">'
        html += f'<span class="search-results" id="results-{table_id}"></span>'
        html += '</div>'

        if total_rows > max_rows:
            html += f'<div class="alert alert-info">Showing {max_rows} of {total_rows} rows</div>'

        html += f'<table class="data-table" id="{table_id}"><thead><tr>'

        # Table headers with sortable class
        for idx, col in enumerate(df_display.columns):
            html += f'<th class="sortable" data-column-index="{idx}" onclick="sortTableByColumn(\'{table_id}\', {idx})">{_esc(str(col))}</th>'
        html += '</tr></thead><tbody>'

        # Table rows
        for _, row in df_display.iterrows():
            html += '<tr>'
            for col in df_display.columns:
                value = _esc(str(row[col])) if pandas.notna(row[col]) else ''
                # Convert newlines to <br> tags for proper HTML rendering
                value = value.replace('\n', '<br>')
                # Display full content without truncation
                html += f'<td>{value}</td>'
            html += '</tr>'

        html += '</tbody></table></div>'
        return html

    def _generate_security_groups_section(self):
        """
        Generate security groups section with data.

        Returns:
            str: HTML string with security groups data
        """
        html = '<h2>Security Groups Assessment</h2>'

        sheet_name = "Global Groups" if self.is_gm else "Security Groups"

        if sheet_name in self.sheets_data:
            df = self.sheets_data[sheet_name]

            # Summary stats
            html += '<div class="summary-grid">'
            html += f'<div class="stat-box"><div class="stat-value">{len(df)}</div><div class="stat-label">Total Groups</div></div>'

            if 'Has Dynamic Membership' in df.columns:
                dynamic_count = df[df['Has Dynamic Membership'] ==
                                   'Yes'].shape[0] if 'Yes' in df['Has Dynamic Membership'].values else 0
                html += f'<div class="stat-box"><div class="stat-value">{dynamic_count}</div><div class="stat-label">Dynamic Groups</div></div>'

            # Calculate member-type percentages based on Member-Types column
            # Valid types: IPAddress, Segment, TransportNode, VirtualMachine, VirtualNetworkInterface
            valid_member_types = {
                'IPAddress': 'IP Address',
                'Segment': 'Segment',
                'TransportNode': 'Transport Node',
                'VirtualMachine': 'Virtual Machine',
                'VirtualNetworkInterface': 'VNI'
            }

            member_type_counts = {}
            total_groups_with_types = 0

            if 'Member-Types' in df.columns:
                for _, row in df.iterrows():
                    member_types_str = str(row['Member-Types']).strip()
                    if member_types_str and member_types_str != 'nan' and member_types_str != '':
                        # Split by newlines to get individual member types
                        types = [t.strip()
                                 for t in member_types_str.splitlines() if t.strip()]
                        for member_type in types:
                            if member_type in valid_member_types:
                                if member_type not in member_type_counts:
                                    member_type_counts[member_type] = 0
                                member_type_counts[member_type] += 1
                                total_groups_with_types += 1

            html += '</div>'

            # Display pie chart if we have member types
            if total_groups_with_types > 0:
                html += '<h3>Member-Type Distribution</h3>'
                html += '<div class="summary-card">'
                html += '<div style="display: flex; gap: 2rem; align-items: center;">'
                html += '<canvas id="memberTypeChart" width="300" height="300"></canvas>'
                html += '<div id="chartLegend"></div>'
                html += '</div></div>'

                # Inject JavaScript data for pie chart
                html += '<script>'
                html += 'window.memberTypeData = {'
                chart_data = {}
                for member_type, count in member_type_counts.items():
                    label = valid_member_types.get(member_type, member_type)
                    chart_data[str(label)] = int(count)
                html += _js_json(chart_data)[1:-1]
                html += '};</script>'

            # Key columns to display
            key_columns = ['Name', 'Member-Types', 'Effective Member Count',
                           'Has Dynamic Membership', 'Virtual Machines', 'IP Addresses', 
                           'Segments', 'Segment Ports', 'DVPG', 'DV Ports', 'VIFs Count',
                           'Related DFW Rules', 'Related IDPS / MPS Rules', 
                           'Other Related In-Use Areas', 'Tags defining membership']
            available_columns = [
                col for col in key_columns if col in df.columns]

            html += '<h3>Security Groups Details</h3>'
            html += self._generate_data_table(df, 'groups-table',
                                              max_rows=10000, columns_to_show=available_columns)
        else:
            html += '<div class="alert alert-info">No security groups data available</div>'

        return html

    def _generate_policies_section(self):
        """
        Generate security policies section with data.

        Returns:
            str: HTML string with policies data
        """
        html = '<h2>Policies & Rules Assessment</h2>'

        sheet_name = "Global Policies" if self.is_gm else "Security Policies"

        if sheet_name in self.sheets_data:
            df = self.sheets_data[sheet_name]

            # Summary stats
            html += '<div class="summary-grid">'

            if 'Policy' in df.columns:
                policy_count = df['Policy'].nunique()
                html += f'<div class="stat-box"><div class="stat-value">{policy_count}</div><div class="stat-label">Total Policies</div></div>'

            html += f'<div class="stat-box"><div class="stat-value">{len(df)}</div><div class="stat-label">Total Rules</div></div>'

            if 'Disabled?' in df.columns:
                # Handle both boolean True and string 'Yes'
                disabled_count = df[
                    (df['Disabled?'] == True) |
                    (df['Disabled?'].astype(str).str.upper() == 'YES')
                ].shape[0]
                html += f'<div class="stat-box"><div class="stat-value">{disabled_count}</div><div class="stat-label">Disabled Rules</div></div>'

            html += '</div>'
            
            # Add pie chart for Action types and bar graph for Categories
            html += '<div class="chart-container"><div class="chart-row">'
            
            # Pie chart for Action types
            if 'Action' in df.columns:
                action_counts = {}
                for action in ['ALLOW', 'DROP', 'REJECT', 'JUMP_TO_APPLICATION']:
                    count = df[df['Action'].str.upper() == action].shape[0]
                    if count > 0:
                        action_counts[action] = count
                
                if action_counts:
                    html += '<div class="chart-box">'
                    html += '<h3>Rules by Action Type</h3>'
                    html += '<div style="display: flex; gap: 2rem; align-items: center;">'
                    html += '<canvas id="actionTypeChart" width="250" height="250"></canvas>'
                    html += '<div id="actionChartLegend"></div>'
                    html += '</div></div>'
                    
                    # Inject JavaScript data for pie chart
                    html += '<script>'
                    html += 'window.actionTypeData = {'
                    chart_data = {}
                    for action, count in action_counts.items():
                        chart_data[str(action)] = int(count)
                    html += _js_json(chart_data)[1:-1]
                    html += '};</script>'
            
            # Bar graph for Categories
            if 'DFW Category' in df.columns:
                category_counts = {}
                for category in ['Emergency', 'Infrastructure', 'Environment', 'Application']:
                    count = df[df['DFW Category'] == category].shape[0]
                    if count > 0:
                        category_counts[category] = count
                
                if category_counts:
                    max_count = max(category_counts.values())
                    html += '<div class="chart-box">'
                    html += '<h3>Rules by Category</h3>'
                    html += '<div class="bar-graph">'
                    
                    for category, count in category_counts.items():
                        percentage = (count / max_count) * 100
                        html += '<div class="bar-item">'
                        html += f'<div class="bar-label"><span class="bar-label-text">{_esc(str(category))}</span><span class="bar-label-value">{count}</span></div>'
                        html += f'<div class="bar-background"><div class="bar-fill" style="width: {percentage}%"></div></div>'
                        html += '</div>'
                    
                    html += '</div></div>'
            
            html += '</div></div>'

            # Key columns to display
            key_columns = ['DFW Category', 'Policy', 'Rule', 'Source', 'Destination',
                           'Services', 'Action', 'Rule ID', 'Context Profiles', 'Policy Scope', 
                           'Rule Scope', 'Logged?', 'Disabled?', 'Hit Count', 'Rule Label', 
                           'Created User', 'Last Modified User', 'Created Time', 'Last Modified']
            available_columns = [
                col for col in key_columns if col in df.columns]

            html += '<h3>Policy Rules Details</h3>'
            html += self._generate_data_table(df, 'policies-table',
                                              max_rows=10000, columns_to_show=available_columns)
        else:
            html += '<div class="alert alert-info">No policies data available</div>'

        return html

    def _generate_vm_inventory_section(self):
        """
        Generate VM Inventory section with data.

        Returns:
            str: HTML string with VM inventory data
        """
        html = '<h2>VM Inventory</h2>'

        if "Inventory VMs" in self.sheets_data:
            df = self.sheets_data["Inventory VMs"].copy()

            # Summary stats
            html += '<div class="summary-grid">'
            html += f'<div class="stat-box"><div class="stat-value">{len(df)}</div><div class="stat-label">Total VMs</div></div>'

            if 'Power State' in df.columns:
                powered_on = df[df['Power State'].astype(str).str.upper() == 'VM_RUNNING'].shape[0]
                html += f'<div class="stat-box"><div class="stat-value">{powered_on}</div><div class="stat-label">Powered On</div></div>'

            if 'Security Groups' in df.columns:
                vms_with_groups = df[df['Security Groups'].astype(str).str.strip() != ''].shape[0]
                html += f'<div class="stat-box"><div class="stat-value">{vms_with_groups}</div><div class="stat-label">VMs with Security Groups</div></div>'

            if 'Tags' in df.columns:
                vms_with_tags = df[df['Tags'].astype(str).str.strip() != ''].shape[0]
                html += f'<div class="stat-box"><div class="stat-value">{vms_with_tags}</div><div class="stat-label">VMs with Tags</div></div>'

            html += '</div>'

            # Add eth0 rule count and consumption % from VM Rule Stats if available
            if "VM Rule Stats" in self.sheets_data and 'Name' in df.columns:
                df_vm_stats = self.sheets_data["VM Rule Stats"]
                
                # Filter for eth0 interfaces only
                if 'DvFilter' in df_vm_stats.columns and 'VM Name' in df_vm_stats.columns:
                    df_eth0 = df_vm_stats[df_vm_stats['DvFilter'].astype(str).str.contains('-eth0-', na=False)].copy()
                    
                    # Create a mapping of VM Name to Rule Count and Consumption
                    vm_rule_map = {}
                    for _, row in df_eth0.iterrows():
                        vm_name = row['VM Name']
                        rule_count = row.get('Rule Count', 'Unknown')
                        consumption = row.get('Consumption', 'Unknown')
                        vm_rule_map[vm_name] = {
                            'rule_count': rule_count,
                            'consumption': consumption
                        }
                    
                    # Add new columns to the VM inventory dataframe
                    df['eth0 Rule Count'] = df['Name'].apply(
                        lambda x: vm_rule_map.get(x, {}).get('rule_count', 'Unknown')
                    )
                    df['eth0 Consumption %'] = df['Name'].apply(
                        lambda x: vm_rule_map.get(x, {}).get('consumption', 'Unknown')
                    )

            html += '<h3>VM Inventory Details</h3>'
            html += self._generate_data_table(df, 'vm-inventory-table', max_rows=10000)
        else:
            html += '<div class="alert alert-info">No VM inventory data available</div>'

        return html

    def _generate_tags_section(self):
        """
        Generate Tags section with data.

        Returns:
            str: HTML string with tags data
        """
        html = '<h2>Tags</h2>'

        if "Tags" in self.sheets_data:
            df = self.sheets_data["Tags"]

            # Summary stats
            html += '<div class="summary-grid">'
            html += f'<div class="stat-box"><div class="stat-value">{len(df)}</div><div class="stat-label">Total Tags</div></div>'

            if 'Tag' in df.columns:
                unique_tags = df['Tag'].nunique()
                html += f'<div class="stat-box"><div class="stat-value">{unique_tags}</div><div class="stat-label">Unique Tag Names</div></div>'

            if 'Scope' in df.columns:
                unique_scopes = df['Scope'].nunique()
                html += f'<div class="stat-box"><div class="stat-value">{unique_scopes}</div><div class="stat-label">Unique Scopes</div></div>'

            html += '</div>'

            html += '<h3>Tags Details</h3>'
            html += self._generate_data_table(df, 'tags-table', max_rows=10000)
        else:
            html += '<div class="alert alert-info">No tags data available</div>'

        return html

    def _generate_infrastructure_section(self):
        """
        Generate infrastructure section with data.

        Returns:
            str: HTML string with infrastructure data
        """
        html = '<h2>Infrastructure Assessment</h2>'

        # Transport Hosts
        if "Transport Hosts" in self.sheets_data:
            df_hosts = self.sheets_data["Transport Hosts"]

            html += '<h3>Transport Hosts</h3>'
            html += '<div class="summary-grid">'
            html += f'<div class="stat-box"><div class="stat-value">{len(df_hosts)}</div><div class="stat-label">Total Hosts</div></div>'

            if 'NSX Enabled' in df_hosts.columns:
                # Check for 'YES' (case-insensitive)
                enabled_count = df_hosts[
                    df_hosts['NSX Enabled'].astype(str).str.upper() == 'YES'
                ].shape[0]
                html += f'<div class="stat-box"><div class="stat-value">{enabled_count}</div><div class="stat-label">NSX Enabled</div></div>'

            if 'Maintenance Mode' in df_hosts.columns:
                # Check for 'ENABLED' (case-insensitive) - not 'DISABLED'
                maint_count = df_hosts[
                    df_hosts['Maintenance Mode'].astype(
                        str).str.upper() == 'ENABLED'
                ].shape[0]
                html += f'<div class="stat-box"><div class="stat-value">{maint_count}</div><div class="stat-label">In Maintenance</div></div>'

            html += '</div>'

            key_columns = ['Hostname', 'IP Address', 'vSphere Cluster',
                           'NSX Enabled', 'NSX VIB Version', 'Maintenance Mode', 'State']
            available_columns = [
                col for col in key_columns if col in df_hosts.columns]
            html += self._generate_data_table(
                df_hosts, 'hosts-table', max_rows=10000, columns_to_show=available_columns)

        # Capacity Usage
        if "Capacity Usage" in self.sheets_data:
            df_capacity = self.sheets_data["Capacity Usage"]

            html += '<h3>Capacity Usage</h3>'
            html += self._generate_data_table(df_capacity,
                                              'capacity-table', max_rows=10000)

        if "Transport Hosts" not in self.sheets_data and "Capacity Usage" not in self.sheets_data:
            html += '<div class="alert alert-info">No infrastructure data available</div>'

        return html

    def _generate_assessments_section(self):
        """
        Generate assessments section with collapsible assessment tables.

        Returns:
            str: HTML string with assessment data
        """
        html = '<h2>Assessment Findings</h2>'
        html += '<p>Click on each assessment to expand and view findings.</p>'

        # Define assessment metadata
        assessments = {
            'AS01': {
                'title': 'Groups with IP-Based Membership',
                'description': 'Security groups that contain only IP addresses as members'
            },
            'AS02': {
                'title': 'Empty Security Groups',
                'description': 'Security groups with no members'
            },
            'AS03': {
                'title': 'Non-Tag-Based Groups',
                'description': 'Security groups not using tag-based membership'
            },
            'AS04': {
                'title': 'Nested Security Groups',
                'description': 'Security groups that contain other groups as members'
            },
            'AS05': {
                'title': 'Unused Security Groups',
                'description': 'Security groups not referenced in any DFW or GFW rules'
            },
            'AS06': {
                'title': 'Groups with Similar Members',
                'description': 'Security groups with overlapping or duplicate effective members'
            },
            'AS07': {
                'title': 'Groups with Static Membership Only',
                'description': 'Security groups using only static membership (no dynamic criteria)'
            },
            'AS08': {
                'title': 'VMs Without Group Membership',
                'description': 'Virtual machines not assigned to any security groups'
            },
            'AS09': {
                'title': 'VMs Without Tags',
                'description': 'Virtual machines with no security tags applied'
            },
            'AS10': {
                'title': 'Rules with Zero Hits',
                'description': 'DFW rules that have never been matched (zero hit count)'
            },
            'AS11': {
                'title': 'Stateless Policies',
                'description': 'Security policies configured as stateless'
            },
            'AS12': {
                'title': 'IP-to-VM Mapping',
                'description': 'Mapping of IP addresses to virtual machines for security groups'
            },
        }

        # Filter assessments based on deployment type (AS08-AS12 are LM-specific)
        if self.is_gm:
            available_assessments = ['AS01', 'AS02',
                                     'AS03', 'AS04', 'AS05', 'AS06', 'AS07']
        else:
            available_assessments = ['AS01', 'AS02', 'AS03', 'AS04', 'AS05', 'AS06', 'AS07',
                                     'AS08', 'AS09', 'AS10', 'AS11', 'AS12']

        # Generate assessment sections
        for assessment_id in available_assessments:
            if assessment_id in self.assessment_data:
                df = self.assessment_data[assessment_id]
                metadata = assessments.get(assessment_id, {})
                title = metadata.get('title', assessment_id)
                description = metadata.get('description', '')
                count = len(df)

                html += '<div class="assessment-section">'
                html += f'<div class="assessment-header" onclick="toggleAssessment(\'{assessment_id}\')">'
                html += f'<div><span class="assessment-title">{assessment_id}: {title}</span>'
                if description:
                    html += f'<div class="assessment-description">{description}</div>'
                html += '</div>'
                html += '<div style="display: flex; align-items: center; gap: 1rem;">'
                html += f'<span class="assessment-count">{count} finding{"s" if count != 1 else ""}</span>'
                html += f'<span class="toggle-icon" id="icon-{assessment_id}">▼</span>'
                html += '</div></div>'
                html += f'<div class="assessment-content" id="content-{assessment_id}">'
                html += self._generate_data_table(
                    df, f'assessment-{assessment_id}', max_rows=10000)
                html += '</div></div>'

        if not any(assessment_id in self.assessment_data for assessment_id in available_assessments):
            html += '<div class="alert alert-info">No assessment data available. Run assessments first using the assess_dfw command.</div>'

        return html

    def generate_lm_report(self):
        """
        Generate Local Manager HTML report.

        Returns:
            str: Complete HTML report for Local Manager
        """
        html = self._get_html_header(
            "VMware vDefend - Local Manager Assessment")

        html += """
        <ul class="nav">
            <li class="nav-item active" onclick="showTab('overview')">Overview</li>
            <li class="nav-item" onclick="showTab('tags')">Tags</li>
            <li class="nav-item" onclick="showTab('vm-inventory')">VM Inventory</li>
            <li class="nav-item" onclick="showTab('groups')">Security Groups</li>
            <li class="nav-item" onclick="showTab('policies')">Policies & Rules</li>
            <li class="nav-item" onclick="showTab('infrastructure')">Infrastructure</li>
            <li class="nav-item" onclick="showTab('assessments')">Assessments</li>
        </ul>
        <div class="content-area">
            <div id="overview" class="tab-content active">
                <h2>Local Manager Assessment Overview</h2>
                <div class="alert alert-info">
                    <strong>Assessment Complete:</strong> This report provides a comprehensive analysis of your vDefend DFW deployment.
                </div>
"""

        # Add summary stats
        try:
            if 'General' in self.sheets_data:
                df_general = self.sheets_data['General']
                html += self._generate_summary_stats(df_general)
                html += self._generate_general_info(df_general)
        except Exception:
            pass

        html += """
            </div>
            
            <div id="tags" class="tab-content">
"""
        html += self._generate_tags_section()
        html += """
            </div>
            
            <div id="vm-inventory" class="tab-content">
"""
        html += self._generate_vm_inventory_section()
        html += """
            </div>
            
            <div id="groups" class="tab-content">
"""
        html += self._generate_security_groups_section()
        html += """
            </div>
            
            <div id="policies" class="tab-content">
"""
        html += self._generate_policies_section()
        html += """
            </div>
            
            <div id="infrastructure" class="tab-content">
"""
        html += self._generate_infrastructure_section()
        html += """
            </div>
            
            <div id="assessments" class="tab-content">
"""
        html += self._generate_assessments_section()
        html += """
            </div>
        </div>
"""

        html += self._get_html_footer()
        return html

    def generate_gm_report(self):
        """
        Generate Global Manager HTML report.

        Returns:
            str: Complete HTML report for Global Manager
        """
        html = self._get_html_header(
            "VMware vDefend - Global Manager Assessment")

        html += """
        <ul class="nav">
            <li class="nav-item active" onclick="showTab('overview')">Overview</li>
            <li class="nav-item" onclick="showTab('global-groups')">Global Groups</li>
            <li class="nav-item" onclick="showTab('global-policies')">Global Policies</li>
            <li class="nav-item" onclick="showTab('federation')">Federation</li>
            <li class="nav-item" onclick="showTab('assessments')">Assessments</li>
        </ul>
        <div class="content-area">
            <div id="overview" class="tab-content active">
                <h2>Global Manager Assessment Overview</h2>
                <div class="alert alert-info">
                    <strong>Assessment Complete:</strong> This report provides analysis of your Global Manager vDefend configuration.
                </div>
"""

        # Add summary stats
        try:
            if 'General' in self.sheets_data:
                df_general = self.sheets_data['General']
                html += self._generate_summary_stats(df_general)
                html += self._generate_general_info(df_general)
        except Exception:
            pass

        html += """
            </div>
            
            <div id="global-groups" class="tab-content">
"""
        html += self._generate_security_groups_section()
        html += """
            </div>
            
            <div id="global-policies" class="tab-content">
"""
        html += self._generate_policies_section()
        html += """
            </div>
            
            <div id="federation" class="tab-content">
"""
        html += self._generate_federation_section()
        html += """
            </div>
            
            <div id="assessments" class="tab-content">
"""
        html += self._generate_assessments_section()
        html += """
            </div>
        </div>
"""

        html += self._get_html_footer()
        return html

    def _generate_federation_section(self):
        """
        Generate federation section with data.

        Returns:
            str: HTML string with federation data
        """
        html = '<h2>Federation Configuration</h2>'

        # Federation Sites
        if "Federation Sites" in self.sheets_data:
            df_sites = self.sheets_data["Federation Sites"]

            html += '<h3>Federation Sites</h3>'
            html += '<div class="summary-grid">'
            html += f'<div class="stat-box"><div class="stat-value">{len(df_sites)}</div><div class="stat-label">Total Sites</div></div>'
            html += '</div>'

            html += self._generate_data_table(df_sites,
                                              'sites-table', max_rows=10000)

        # Federation Domains
        if "Federation Domains" in self.sheets_data:
            df_domains = self.sheets_data["Federation Domains"]

            html += '<h3>Federation Domains</h3>'
            html += '<div class="summary-grid">'
            html += f'<div class="stat-box"><div class="stat-value">{len(df_domains)}</div><div class="stat-label">Total Domains</div></div>'
            html += '</div>'

            html += self._generate_data_table(df_domains,
                                              'domains-table', max_rows=10000)

        if "Federation Sites" not in self.sheets_data and "Federation Domains" not in self.sheets_data:
            html += '<div class="alert alert-info">No federation data available</div>'

        return html

    def generate_report(self, output_file=None):
        """
        Generate HTML report based on deployment type.

        Args:
            output_file (str): Optional output file path

        Returns:
            str: Path to generated HTML file
        """
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            if self.is_gm:
                output_file = f"vDefend_GM_Assessment_Report_{timestamp}.html"
            else:
                output_file = f"vDefend_LM_Assessment_Report_{timestamp}.html"

        if self.is_gm:
            html_content = self.generate_gm_report()
        else:
            html_content = self.generate_lm_report()

        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)

        return output_file
