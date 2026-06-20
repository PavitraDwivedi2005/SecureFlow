import os
import json
import jinja2
import logging
from datetime import datetime

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SecureFlow Scan Report</title>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600;800&family=Inter:wght@300;400;500;700&display=swap" rel="stylesheet">
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        :root {
            --bg-primary: #0a0e17;
            --bg-secondary: #131c2c;
            --bg-card: rgba(30, 41, 59, 0.4);
            --border-color: rgba(255, 255, 255, 0.08);
            
            --text-primary: #f8fafc;
            --text-secondary: #94a3b8;
            --text-muted: #64748b;
            
            --color-critical: #ef4444;
            --color-high: #f97316;
            --color-medium: #eab308;
            --color-low: #3b82f6;
            --color-pass: #10b981;
            --color-neutral: #a855f7;
            
            --shadow-glow-pass: 0 0 25px rgba(16, 185, 129, 0.25);
            --shadow-glow-block: 0 0 25px rgba(239, 68, 68, 0.25);
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }

        body {
            background-color: var(--bg-primary);
            color: var(--text-primary);
            font-family: 'Inter', sans-serif;
            line-height: 1.5;
            padding-bottom: 50px;
        }

        header {
            background: linear-gradient(135deg, var(--bg-secondary) 0%, #0d1527 100%);
            border-bottom: 1px solid var(--border-color);
            padding: 24px 5%;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }

        .logo-container {
            display: flex;
            align-items: center;
            gap: 12px;
        }

        .logo-icon {
            width: 38px;
            height: 38px;
            background: linear-gradient(135deg, #a855f7 0%, #6366f1 100%);
            border-radius: 10px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-weight: 800;
            font-size: 1.2rem;
            color: white;
            box-shadow: 0 4px 15px rgba(99, 102, 241, 0.4);
        }

        .logo-text h1 {
            font-family: 'Outfit', sans-serif;
            font-size: 1.4rem;
            font-weight: 800;
            letter-spacing: 0.5px;
        }

        .logo-text span {
            color: var(--color-neutral);
        }

        .logo-sub {
            font-size: 0.75rem;
            color: var(--text-secondary);
        }

        .scan-meta {
            text-align: right;
            font-size: 0.85rem;
            color: var(--text-secondary);
        }

        .scan-meta span {
            font-weight: 600;
            color: var(--text-primary);
        }

        main {
            max-width: 1400px;
            margin: 40px auto 0;
            padding: 0 24px;
        }

        .dashboard-grid {
            display: grid;
            grid-template-columns: 2fr 1fr;
            gap: 30px;
            margin-bottom: 40px;
        }

        @media (max-width: 968px) {
            .dashboard-grid {
                grid-template-columns: 1fr;
            }
        }

        .card {
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 16px;
            padding: 30px;
            backdrop-filter: blur(12px);
            -webkit-backdrop-filter: blur(12px);
            box-shadow: 0 8px 32px rgba(0, 0, 0, 0.2);
        }

        .status-hero {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 20px;
            height: 100%;
        }

        .status-details h2 {
            font-family: 'Outfit', sans-serif;
            font-size: 2.2rem;
            font-weight: 800;
            margin-bottom: 8px;
        }

        .status-badge {
            display: inline-flex;
            align-items: center;
            padding: 6px 16px;
            border-radius: 30px;
            font-size: 0.9rem;
            font-weight: 700;
            letter-spacing: 0.5px;
            text-transform: uppercase;
        }

        .status-badge.allowed {
            background-color: rgba(16, 185, 129, 0.1);
            color: var(--color-pass);
            border: 1px solid rgba(16, 185, 129, 0.3);
            box-shadow: var(--shadow-glow-pass);
        }

        .status-badge.blocked {
            background-color: rgba(239, 68, 68, 0.1);
            color: var(--color-critical);
            border: 1px solid rgba(239, 68, 68, 0.3);
            box-shadow: var(--shadow-glow-block);
        }

        .gate-reasons {
            margin-top: 15px;
            list-style-type: none;
        }

        .gate-reasons li {
            font-size: 0.9rem;
            color: var(--text-secondary);
            margin-bottom: 8px;
            padding-left: 18px;
            position: relative;
        }

        .gate-reasons li::before {
            content: "•";
            position: absolute;
            left: 0;
            color: var(--color-critical);
            font-size: 1.2rem;
        }

        .score-container {
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            min-width: 150px;
        }

        .score-circle {
            position: relative;
            width: 120px;
            height: 120px;
            border-radius: 50%;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            font-family: 'Outfit', sans-serif;
            background: radial-gradient(circle, var(--bg-secondary) 60%, transparent 100%);
        }

        .score-val {
            font-size: 2.2rem;
            font-weight: 800;
            line-height: 1.1;
        }

        .score-lbl {
            font-size: 0.75rem;
            color: var(--text-secondary);
            text-transform: uppercase;
            letter-spacing: 1px;
        }

        .score-circle svg {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            transform: rotate(-90deg);
        }

        .score-circle circle {
            fill: none;
            stroke-width: 8;
        }

        .score-circle .bg {
            stroke: rgba(255, 255, 255, 0.05);
        }

        .score-circle .bar {
            stroke-linecap: round;
            transition: stroke-dashoffset 1s ease-in-out;
        }

        .metrics-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 15px;
            margin-top: 20px;
        }

        .metric-card {
            background: rgba(255, 255, 255, 0.02);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 15px;
            text-align: center;
        }

        .metric-card.critical { border-left: 4px solid var(--color-critical); }
        .metric-card.high { border-left: 4px solid var(--color-high); }
        .metric-card.medium { border-left: 4px solid var(--color-medium); }
        .metric-card.low { border-left: 4px solid var(--color-low); }

        .metric-num {
            font-family: 'Outfit', sans-serif;
            font-size: 1.6rem;
            font-weight: 800;
            margin-bottom: 2px;
        }

        .metric-lbl {
            font-size: 0.75rem;
            color: var(--text-secondary);
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .charts-card {
            display: flex;
            align-items: center;
            justify-content: center;
            height: 100%;
        }

        .charts-card canvas {
            max-height: 220px;
        }

        .section-header {
            font-family: 'Outfit', sans-serif;
            font-size: 1.5rem;
            font-weight: 700;
            margin-bottom: 20px;
            display: flex;
            align-items: center;
            gap: 10px;
        }

        .section-header span {
            background: rgba(255, 255, 255, 0.05);
            padding: 2px 10px;
            border-radius: 20px;
            font-size: 0.85rem;
            color: var(--text-secondary);
        }

        .tabs-header {
            display: flex;
            border-bottom: 1px solid var(--border-color);
            margin-bottom: 25px;
            gap: 5px;
        }

        .tab-btn {
            background: none;
            border: none;
            color: var(--text-secondary);
            font-family: 'Inter', sans-serif;
            font-size: 0.95rem;
            font-weight: 600;
            padding: 12px 20px;
            cursor: pointer;
            position: relative;
            transition: color 0.2s;
        }

        .tab-btn:hover {
            color: var(--text-primary);
        }

        .tab-btn.active {
            color: var(--color-neutral);
        }

        .tab-btn.active::after {
            content: "";
            position: absolute;
            bottom: -1px;
            left: 0;
            width: 100%;
            height: 2px;
            background-color: var(--color-neutral);
            box-shadow: 0 0 10px rgba(168, 85, 247, 0.5);
        }

        .findings-list {
            display: flex;
            flex-direction: column;
            gap: 20px;
        }

        .finding-item {
            background: rgba(255, 255, 255, 0.015);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            overflow: hidden;
            transition: transform 0.2s, background-color 0.2s;
        }

        .finding-item:hover {
            background: rgba(255, 255, 255, 0.03);
        }

        .finding-header {
            padding: 20px;
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            gap: 20px;
            cursor: pointer;
        }

        .finding-title-section {
            display: flex;
            align-items: center;
            gap: 12px;
        }

        .finding-badge {
            font-size: 0.75rem;
            font-weight: 700;
            padding: 3px 10px;
            border-radius: 6px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            width: 80px;
            text-align: center;
        }

        .finding-badge.critical { background: rgba(239, 68, 68, 0.15); color: var(--color-critical); border: 1px solid rgba(239, 68, 68, 0.3); }
        .finding-badge.high { background: rgba(249, 115, 22, 0.15); color: var(--color-high); border: 1px solid rgba(249, 115, 22, 0.3); }
        .finding-badge.medium { background: rgba(234, 179, 8, 0.15); color: var(--color-medium); border: 1px solid rgba(234, 179, 8, 0.3); }
        .finding-badge.low { background: rgba(59, 130, 246, 0.15); color: var(--color-low); border: 1px solid rgba(59, 130, 246, 0.3); }

        .finding-title {
            font-family: 'Outfit', sans-serif;
            font-weight: 700;
            font-size: 1.1rem;
        }

        .finding-scanner {
            font-size: 0.75rem;
            color: var(--text-muted);
            text-transform: uppercase;
            background: rgba(255, 255, 255, 0.05);
            padding: 2px 6px;
            border-radius: 4px;
        }

        .finding-meta {
            font-size: 0.85rem;
            color: var(--text-secondary);
            text-align: right;
        }

        .finding-meta span {
            color: var(--text-primary);
            font-weight: 500;
        }

        .finding-body {
            padding: 0 20px 20px 20px;
            border-top: 1px dashed var(--border-color);
            background: rgba(0, 0, 0, 0.1);
        }

        .finding-desc {
            margin: 15px 0;
            font-size: 0.95rem;
            color: var(--text-secondary);
        }

        .code-container {
            background-color: #05070a;
            border: 1px solid rgba(255, 255, 255, 0.05);
            border-radius: 8px;
            padding: 15px;
            font-family: 'Courier New', Courier, monospace;
            font-size: 0.85rem;
            overflow-x: auto;
            position: relative;
        }

        .code-header {
            position: absolute;
            top: 5px;
            right: 10px;
            font-size: 0.7rem;
            color: var(--text-muted);
            text-transform: uppercase;
        }

        .code-snippet {
            color: #38bdf8;
            white-space: pre-wrap;
            word-break: break-all;
        }

        .empty-state {
            text-align: center;
            padding: 50px;
            color: var(--text-secondary);
            font-size: 1.1rem;
            background: rgba(255, 255, 255, 0.01);
            border: 1px dashed var(--border-color);
            border-radius: 12px;
        }

        .empty-icon {
            font-size: 3rem;
            color: var(--color-pass);
            margin-bottom: 15px;
        }
    </style>
</head>
<body>

    <header>
        <div class="logo-container">
            <div class="logo-icon">S</div>
            <div class="logo-text">
                <h1>Secure<span>Flow</span></h1>
                <div class="logo-sub">PipelineShield Scan Result</div>
            </div>
        </div>
        <div class="scan-meta">
            <div>Target Directory: <span id="meta-target">{{ summary.target_dir }}</span></div>
            <div>Scanned On: <span id="meta-date">{{ summary.timestamp }}</span></div>
        </div>
    </header>

    <main>
        <div class="dashboard-grid">
            <div class="card">
                <div class="status-hero">
                    <div class="status-details">
                        <div class="status-badge {{ result.status.lower() }}">{{ result.status }}</div>
                        <h2 style="margin-top: 15px;">
                            {% if result.passed %}
                            Deployment Allowed
                            {% else %}
                            Deployment Blocked
                            {% endif %}
                        </h2>
                        {% if result.reasons %}
                        <ul class="gate-reasons">
                            {% for reason in result.reasons %}
                            <li>{{ reason }}</li>
                            {% endfor %}
                        </ul>
                        {% else %}
                        <p style="color: var(--text-secondary); margin-top: 5px;">All quality gates passed successfully. The codebase meets minimum security criteria.</p>
                        {% endif %}
                    </div>
                    
                    <div class="score-container">
                        <div class="score-circle">
                            <svg>
                                <circle class="bg" cx="60" cy="60" r="50"></circle>
                                <circle class="bar" cx="60" cy="60" r="50" 
                                        stroke="{% if result.passed %}var(--color-pass){% else %}var(--color-critical){% endif %}" 
                                        stroke-dasharray="314.16" 
                                        stroke-dashoffset="{{ 314.16 - (result.score / 100 * 314.16) }}"></circle>
                            </svg>
                            <span class="score-val">{{ result.score }}</span>
                            <span class="score-lbl">Score</span>
                        </div>
                    </div>
                </div>
            </div>

            <div class="card">
                <div class="charts-card">
                    <canvas id="vulnChart"></canvas>
                </div>
            </div>
        </div>

        <div class="card" style="margin-bottom: 40px; padding: 20px;">
            <div class="metrics-grid">
                <div class="metric-card critical">
                    <div class="metric-num" style="color: var(--color-critical);">{{ result.counts.Critical }}</div>
                    <div class="metric-lbl">Critical</div>
                </div>
                <div class="metric-card high">
                    <div class="metric-num" style="color: var(--color-high);">{{ result.counts.High }}</div>
                    <div class="metric-lbl">High</div>
                </div>
                <div class="metric-card medium">
                    <div class="metric-num" style="color: var(--color-medium);">{{ result.counts.Medium }}</div>
                    <div class="metric-lbl">Medium</div>
                </div>
                <div class="metric-card low">
                    <div class="metric-num" style="color: var(--color-low);">{{ result.counts.Low }}</div>
                    <div class="metric-lbl">Low</div>
                </div>
            </div>
        </div>

        <div class="section-header">
            Vulnerability Triage
            <span>Total Findings: {{ findings|length }}</span>
        </div>

        <div class="tabs-header">
            <button class="tab-btn active" onclick="filterFindings('all', this)">All ({{ findings|length }})</button>
            <button class="tab-btn" onclick="filterFindings('sast', this)">SAST ({{ summary.scanner_counts.sast }})</button>
            <button class="tab-btn" onclick="filterFindings('dependency', this)">Dependency ({{ summary.scanner_counts.dependency }})</button>
            <button class="tab-btn" onclick="filterFindings('secrets', this)">Secrets ({{ summary.scanner_counts.secrets }})</button>
            <button class="tab-btn" onclick="filterFindings('container', this)">Container ({{ summary.scanner_counts.container }})</button>
        </div>

        <div class="findings-list">
            {% if findings %}
                {% for finding in findings %}
                <div class="finding-item" data-scanner="{{ finding.scanner }}">
                    <div class="finding-header" onclick="toggleFinding(this)">
                        <div class="finding-title-section">
                            <div class="finding-badge {{ finding.severity.lower() }}">{{ finding.severity }}</div>
                            <div>
                                <span class="finding-title">{{ finding.type }}</span>
                                <span class="finding-scanner">{{ finding.scanner }}</span>
                            </div>
                        </div>
                        <div class="finding-meta">
                            File: <span>{{ finding.file }}</span>
                            {% if finding.line %}
                            <br>Line: <span>{{ finding.line }}</span>
                            {% endif %}
                        </div>
                    </div>
                    <div class="finding-body" style="display: none;">
                        <p class="finding-desc">{{ finding.description }}</p>
                        {% if finding.snippet %}
                        <div class="code-container">
                            <div class="code-header">Snippet / Cause</div>
                            <code class="code-snippet">{{ finding.snippet }}</code>
                        </div>
                        {% endif %}
                    </div>
                </div>
                {% endfor %}
            {% else %}
                <div class="empty-state">
                    <div class="empty-icon">✓</div>
                    <h3>No Vulnerabilities Found!</h3>
                    <p>Your codebase looks secure. Good job!</p>
                </div>
            {% endif %}
        </div>
    </main>

    <script>
        // Collapsible findings
        function toggleFinding(header) {
            const body = header.nextElementSibling;
            if (body.style.display === 'none') {
                body.style.display = 'block';
            } else {
                body.style.display = 'none';
            }
        }

        // Tab Filtering
        function filterFindings(scanner, btn) {
            // Remove active classes
            document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');

            const items = document.querySelectorAll('.finding-item');
            items.forEach(item => {
                if (scanner === 'all' || item.getAttribute('data-scanner') === scanner) {
                    item.style.display = 'block';
                } else {
                    item.style.display = 'none';
                }
            });
        }

        // Chart Rendering
        const ctx = document.getElementById('vulnChart').getContext('2d');
        new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: ['Critical', 'High', 'Medium', 'Low'],
                datasets: [{
                    label: 'Findings Severity Distribution',
                    data: [
                        {{ result.counts.Critical }},
                        {{ result.counts.High }},
                        {{ result.counts.Medium }},
                        {{ result.counts.Low }}
                    ],
                    backgroundColor: [
                        '#ef4444',
                        '#f97316',
                        '#eab308',
                        '#3b82f6'
                    ],
                    borderWidth: 0,
                    hoverOffset: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'right',
                        labels: {
                            color: '#94a3b8',
                            font: {
                                family: 'Inter',
                                size: 12
                            }
                        }
                    }
                },
                cutout: '70%'
            }
        });
    </script>
</body>
</html>
"""

def generate_report(findings, result, target_dir, output_dir=None):
    """Generate report.json and report.html based on findings and gate evaluation."""
    if output_dir is None:
        output_dir = os.getcwd()
        
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Calculate counts per scanner
    scanner_counts = {
        "sast": 0,
        "dependency": 0,
        "secrets": 0,
        "container": 0
    }
    for f in findings:
        sc = f.get("scanner", "sast")
        if sc in scanner_counts:
            scanner_counts[sc] += 1
            
    report_data = {
        "summary": {
            "target_dir": os.path.abspath(target_dir),
            "timestamp": timestamp,
            "total_findings": len(findings),
            "scanner_counts": scanner_counts
        },
        "result": result,
        "findings": findings
    }
    
    # Write JSON report
    json_path = os.path.join(output_dir, "report.json")
    try:
        with open(json_path, "w", encoding="utf-8") as jf:
            json.dump(report_data, jf, indent=2)
        logging.info(f"Report: Saved JSON report to {json_path}")
    except Exception as e:
        logging.error(f"Report: Failed to write JSON report ({e})")
        
    # Render and write HTML report
    html_path = os.path.join(output_dir, "report.html")
    try:
        template = jinja2.Template(HTML_TEMPLATE)
        html_content = template.render(
            summary=report_data["summary"],
            result=report_data["result"],
            findings=report_data["findings"]
        )
        
        with open(html_path, "w", encoding="utf-8") as hf:
            hf.write(html_content)
        logging.info(f"Report: Saved HTML report dashboard to {html_path}")
    except Exception as e:
        logging.error(f"Report: Failed to write HTML report ({e})")
        
    return json_path, html_path
