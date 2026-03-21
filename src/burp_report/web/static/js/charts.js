/* Chart.js helper utilities */

const SEVERITY_COLORS = {
    High: '#dc3545',
    Medium: '#fd7e14',
    Low: '#0dcaf0',
    Information: '#6c757d',
};

const CONFIDENCE_COLORS = {
    Certain: '#198754',
    Firm: '#0d6efd',
    Tentative: '#adb5bd',
};

/**
 * Fetch project stats from the API.
 */
async function fetchProjectStats(projectId) {
    const response = await fetch(`/api/projects/${projectId}/stats`);
    return response.json();
}

/**
 * Create a severity doughnut chart.
 */
function createSeverityChart(canvasId, data) {
    const labels = Object.keys(data);
    const values = Object.values(data);
    const colors = labels.map(l => SEVERITY_COLORS[l] || '#999');

    return new Chart(document.getElementById(canvasId), {
        type: 'doughnut',
        data: {
            labels: labels,
            datasets: [{
                data: values,
                backgroundColor: colors,
                borderWidth: 0,
            }],
        },
        options: {
            responsive: true,
            plugins: {
                legend: { position: 'bottom' },
            },
        },
    });
}

/**
 * Create a horizontal bar chart for host breakdown.
 */
function createHostChart(canvasId, data) {
    const labels = Object.keys(data);
    const values = Object.values(data);

    return new Chart(document.getElementById(canvasId), {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Findings',
                data: values,
                backgroundColor: '#0d6efd',
                borderRadius: 4,
            }],
        },
        options: {
            responsive: true,
            indexAxis: labels.length > 5 ? 'y' : 'x',
            plugins: {
                legend: { display: false },
            },
            scales: {
                y: { beginAtZero: true },
            },
        },
    });
}
