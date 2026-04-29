/**
 * CyberSentinel — Real-Time D3 Threat Map
 * Renders an interactive world map using D3.js + TopoJSON.
 * Dynamically plots threat markers from scan results with geo data.
 */

const ThreatMap = (() => {
    // ─── State ────────────────────────────────────────────────────────────────
    const mapState = {
        svg: null,
        projection: null,
        path: null,
        gMarkers: null,
        gPulses: null,
        gArcs: null,
        countryShapes: null,
        threats: [],            // { lat, lon, city, country, countryCode, score, verdict, url, timestamp }
        countryCounts: {},      // countryCode → { name, count }
        heatmapVisible: true,
        ready: false,
        tooltip: null,
    };

    const TOPO_URL = 'https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json';

    // ─── Color helpers ────────────────────────────────────────────────────────
    function threatColor(score) {
        if (score <= 30) return '#10b981';
        if (score <= 60) return '#f59e0b';
        return '#ef4444';
    }

    function threatGlow(score) {
        if (score <= 30) return 'rgba(16, 185, 129, 0.25)';
        if (score <= 60) return 'rgba(245, 158, 11, 0.25)';
        return 'rgba(239, 68, 68, 0.25)';
    }

    function severityLabel(score) {
        if (score <= 30) return 'Low';
        if (score <= 60) return 'Medium';
        if (score <= 80) return 'High';
        return 'Critical';
    }

    // ─── Initialize Map ───────────────────────────────────────────────────────
    async function init() {
        const container = document.getElementById('world-map');
        if (!container) return;

        // Clear the loading state
        container.innerHTML = '';

        const rect = container.getBoundingClientRect();
        const width = rect.width || 800;
        const height = rect.height || 400;

        // Create SVG
        mapState.svg = d3.select(container)
            .append('svg')
            .attr('viewBox', `0 0 ${width} ${height}`)
            .attr('preserveAspectRatio', 'xMidYMid meet')
            .style('width', '100%')
            .style('height', '100%');

        // Projection
        mapState.projection = d3.geoNaturalEarth1()
            .scale(width / 5.8)
            .translate([width / 2, height / 2]);

        mapState.path = d3.geoPath().projection(mapState.projection);

        // Defs for glow filters
        const defs = mapState.svg.append('defs');

        // Glow filter for threat markers
        const glowFilter = defs.append('filter')
            .attr('id', 'threat-glow')
            .attr('x', '-50%').attr('y', '-50%')
            .attr('width', '200%').attr('height', '200%');
        glowFilter.append('feGaussianBlur')
            .attr('in', 'SourceGraphic')
            .attr('stdDeviation', '4')
            .attr('result', 'blur');
        const merge = glowFilter.append('feMerge');
        merge.append('feMergeNode').attr('in', 'blur');
        merge.append('feMergeNode').attr('in', 'SourceGraphic');

        // Background
        mapState.svg.append('rect')
            .attr('width', width)
            .attr('height', height)
            .attr('fill', 'transparent');

        // Grid/graticule
        const graticule = d3.geoGraticule().step([30, 30]);
        mapState.svg.append('path')
            .datum(graticule())
            .attr('d', mapState.path)
            .attr('class', 'graticule')
            .attr('fill', 'none')
            .attr('stroke', '#1e2025')
            .attr('stroke-width', 0.4)
            .attr('stroke-opacity', 0.5);

        // Load world topology
        try {
            const world = await d3.json(TOPO_URL);
            const countries = topojson.feature(world, world.objects.countries);

            mapState.countryShapes = mapState.svg.append('g')
                .attr('class', 'countries')
                .selectAll('path')
                .data(countries.features)
                .enter()
                .append('path')
                .attr('d', mapState.path)
                .attr('class', 'country')
                .attr('fill', '#1e2025')
                .attr('stroke', '#2a2d32')
                .attr('stroke-width', 0.5);

            // Layers for markers
            mapState.gArcs = mapState.svg.append('g').attr('class', 'arcs-layer');
            mapState.gPulses = mapState.svg.append('g').attr('class', 'pulses-layer');
            mapState.gMarkers = mapState.svg.append('g').attr('class', 'markers-layer');

            mapState.ready = true;

            // Update overlays
            updateConnectionStatus('connected', 'Live');
            updateStatsPanel();
            updateLegend();
            initMapControls();

        } catch (err) {
            console.error('Threat Map: Failed to load topology', err);
            container.innerHTML = `
                <div class="map-error">
                    <i class="ph ph-warning-circle"></i>
                    <span>Failed to load map data</span>
                </div>`;
            updateConnectionStatus('error', 'Offline');
        }

        // Tooltip div
        mapState.tooltip = d3.select('body')
            .append('div')
            .attr('class', 'threat-tooltip')
            .style('opacity', 0)
            .style('display', 'none');
    }

    // ─── Add Threat from Scan Result ──────────────────────────────────────────
    function addThreat(scanResult) {
        if (!mapState.ready || !scanResult.geo) return;

        const geo = scanResult.geo;
        const threat = {
            lat: geo.lat,
            lon: geo.lon,
            city: geo.city || 'Unknown',
            country: geo.country || 'Unknown',
            countryCode: geo.countryCode || '',
            ip: geo.ip || '',
            isp: geo.isp || '',
            score: scanResult.score,
            verdict: scanResult.verdict,
            url: scanResult.url,
            timestamp: new Date(),
        };

        mapState.threats.push(threat);

        // Update country counts
        const cc = threat.countryCode;
        if (cc) {
            if (!mapState.countryCounts[cc]) {
                mapState.countryCounts[cc] = { name: threat.country, count: 0 };
            }
            mapState.countryCounts[cc].count++;
        }

        // Render the new marker
        renderThreatMarker(threat);

        // Update overlays
        updateStatsPanel();
        updateCountryHeatmap();

        // Animate arc from center to threat location
        animateAttackArc(threat);
    }

    // ─── Render a single threat marker ────────────────────────────────────────
    function renderThreatMarker(threat) {
        if (!mapState.projection) return;

        const [x, y] = mapState.projection([threat.lon, threat.lat]);
        if (isNaN(x) || isNaN(y)) return;

        const color = threatColor(threat.score);
        const glowColor = threatGlow(threat.score);
        const size = Math.max(4, Math.min(12, threat.score / 10));

        // Pulse ring (animated)
        const pulse = mapState.gPulses.append('circle')
            .attr('cx', x).attr('cy', y)
            .attr('r', size)
            .attr('fill', 'none')
            .attr('stroke', color)
            .attr('stroke-width', 1.5)
            .attr('opacity', 0.8);

        pulse.transition()
            .duration(2000)
            .ease(d3.easeQuadOut)
            .attr('r', size * 4)
            .attr('opacity', 0)
            .on('end', function () {
                // Keep a subtle repeating pulse
                d3.select(this).remove();
            });

        // Glow circle
        mapState.gMarkers.append('circle')
            .attr('cx', x).attr('cy', y)
            .attr('r', size * 2.5)
            .attr('fill', glowColor)
            .attr('filter', 'url(#threat-glow)')
            .attr('opacity', 0)
            .transition()
            .duration(600)
            .attr('opacity', 0.6);

        // Main marker dot
        const marker = mapState.gMarkers.append('circle')
            .attr('cx', x).attr('cy', y)
            .attr('r', 0)
            .attr('fill', color)
            .attr('stroke', 'rgba(255,255,255,0.15)')
            .attr('stroke-width', 1)
            .attr('cursor', 'pointer')
            .datum(threat);

        marker.transition()
            .duration(500)
            .ease(d3.easeBackOut.overshoot(2))
            .attr('r', size);

        // Repeating pulse animation on marker
        function pulsate() {
            marker.transition()
                .duration(1200)
                .attr('r', size * 1.3)
                .attr('opacity', 0.7)
                .transition()
                .duration(1200)
                .attr('r', size)
                .attr('opacity', 1)
                .on('end', pulsate);
        }
        pulsate();

        // Tooltip events
        marker.on('mouseover', function (event, d) {
            const sev = severityLabel(d.score);
            const sevClass = sev.toLowerCase();

            mapState.tooltip
                .style('display', 'block')
                .transition().duration(150).style('opacity', 1);

            mapState.tooltip.html(`
                <div class="tooltip-header">
                    <strong>${d.city}, ${d.country}</strong>
                    <span class="severity severity-${sevClass}">${sev}</span>
                </div>
                <div class="tooltip-body">
                    <div><strong>URL:</strong> ${d.url.length > 50 ? d.url.slice(0, 50) + '…' : d.url}</div>
                    <div><strong>Score:</strong> ${d.score}/100 · <strong>Verdict:</strong> ${d.verdict}</div>
                    <div><strong>IP:</strong> ${d.ip}${d.isp ? ' · ' + d.isp : ''}</div>
                    <div class="tooltip-time">${d.timestamp.toLocaleString()}</div>
                </div>
            `);
        })
        .on('mousemove', function (event) {
            mapState.tooltip
                .style('left', (event.pageX + 14) + 'px')
                .style('top', (event.pageY - 10) + 'px');
        })
        .on('mouseout', function () {
            mapState.tooltip.transition().duration(200)
                .style('opacity', 0)
                .on('end', () => mapState.tooltip.style('display', 'none'));
        });
    }

    // ─── Attack Arc Animation ─────────────────────────────────────────────────
    function animateAttackArc(threat) {
        if (!mapState.projection) return;

        const [tx, ty] = mapState.projection([threat.lon, threat.lat]);
        // Arc origin: top-center of the map
        const svgNode = mapState.svg.node();
        const vb = svgNode.viewBox.baseVal;
        const ox = vb.width / 2;
        const oy = 20;

        if (isNaN(tx) || isNaN(ty)) return;

        // Quadratic bezier control point
        const cx = (ox + tx) / 2;
        const cy = Math.min(oy, ty) - 60;

        const color = threatColor(threat.score);
        const arcPath = `M ${ox},${oy} Q ${cx},${cy} ${tx},${ty}`;

        const arc = mapState.gArcs.append('path')
            .attr('d', arcPath)
            .attr('fill', 'none')
            .attr('stroke', color)
            .attr('stroke-width', 1.5)
            .attr('stroke-linecap', 'round')
            .attr('opacity', 0.8)
            .attr('class', 'attack-arc');

        const totalLen = arc.node().getTotalLength();
        arc.attr('stroke-dasharray', totalLen)
            .attr('stroke-dashoffset', totalLen)
            .transition()
            .duration(1200)
            .ease(d3.easeQuadOut)
            .attr('stroke-dashoffset', 0)
            .transition()
            .duration(800)
            .attr('opacity', 0)
            .remove();
    }

    // ─── Country heatmap coloring ─────────────────────────────────────────────
    function updateCountryHeatmap() {
        if (!mapState.countryShapes || !mapState.heatmapVisible) return;

        // Build a map of country name → count (we don't have ISO numeric IDs easily)
        const maxCount = Math.max(1, ...Object.values(mapState.countryCounts).map(c => c.count));

        mapState.countryShapes
            .transition().duration(500)
            .attr('fill', function (d) {
                // Try to find by matching country name from our counts
                const match = Object.values(mapState.countryCounts).find(c => {
                    const name = c.name.toLowerCase();
                    const shapeName = (d.properties.name || '').toLowerCase();
                    return name === shapeName || shapeName.includes(name) || name.includes(shapeName);
                });
                if (match) {
                    const intensity = match.count / maxCount;
                    const r = Math.round(30 + intensity * 180);
                    const g = Math.round(32 - intensity * 20);
                    const b = Math.round(37 - intensity * 20);
                    return `rgb(${r}, ${g}, ${b})`;
                }
                return '#1e2025';
            });
    }

    // ─── Update stats overlay ─────────────────────────────────────────────────
    function updateStatsPanel() {
        const panel = document.getElementById('threat-stats');
        if (!panel) return;

        const total = mapState.threats.length;
        const countries = Object.keys(mapState.countryCounts).length;

        if (total === 0) {
            panel.innerHTML = `
                <div class="stat-item">
                    <span class="stat-value">0</span>
                    <span class="stat-label">Threats Plotted</span>
                </div>
                <div class="stat-item">
                    <span class="stat-value">0</span>
                    <span class="stat-label">Countries</span>
                </div>
                <div class="stat-breakdown">
                    <p style="font-size:11px;color:var(--text-dim);margin:0">
                        Scan URLs to see threat origins on the map
                    </p>
                </div>`;
            return;
        }

        // Top countries
        const sorted = Object.entries(mapState.countryCounts)
            .map(([code, data]) => ({ code, ...data }))
            .sort((a, b) => b.count - a.count)
            .slice(0, 5);

        const maxCount = sorted[0]?.count || 1;

        let countryRows = sorted.map(c => `
            <div class="stat-row">
                <span class="count">${c.count}</span>
                <span>${c.name}</span>
            </div>`).join('');

        panel.innerHTML = `
            <div class="stat-item">
                <span class="stat-value">${total}</span>
                <span class="stat-label">Threats Plotted</span>
            </div>
            <div class="stat-item">
                <span class="stat-value">${countries}</span>
                <span class="stat-label">Countries</span>
            </div>
            <div class="stat-breakdown">
                <h4>Top Origins</h4>
                ${countryRows}
            </div>`;
    }

    // ─── Update legend overlay ────────────────────────────────────────────────
    function updateLegend() {
        const legend = document.getElementById('threat-map-legend');
        if (!legend) return;

        legend.innerHTML = `
            <div class="legend-item">
                <span class="legend-color" style="background:#ef4444"></span>
                High Risk (61-100)
            </div>
            <div class="legend-item">
                <span class="legend-color" style="background:#f59e0b"></span>
                Warning (31-60)
            </div>
            <div class="legend-item">
                <span class="legend-color" style="background:#10b981"></span>
                Safe (0-30)
            </div>`;
    }

    // ─── Connection status ────────────────────────────────────────────────────
    function updateConnectionStatus(status, text) {
        const el = document.getElementById('connection-status');
        if (!el) return;

        const dot = el.querySelector('.status-dot');
        const label = el.querySelector('.status-text');

        if (dot) {
            dot.className = 'status-dot ' + status;
        }
        if (label) {
            label.textContent = text;
        }
    }

    // ─── Map controls ─────────────────────────────────────────────────────────
    function initMapControls() {
        const resetBtn = document.getElementById('btn-reset-view');
        const heatmapBtn = document.getElementById('btn-toggle-heatmap');
        const controlsBar = document.getElementById('threat-map-controls');

        if (resetBtn) {
            resetBtn.addEventListener('click', () => {
                // Clear all threats and reset map
                mapState.threats = [];
                mapState.countryCounts = {};
                if (mapState.gMarkers) mapState.gMarkers.selectAll('*').remove();
                if (mapState.gPulses) mapState.gPulses.selectAll('*').remove();
                if (mapState.gArcs) mapState.gArcs.selectAll('*').remove();
                updateStatsPanel();
                resetCountryColors();
                if (typeof showToast === 'function') showToast('Threat map reset', 'info');
            });
        }

        if (heatmapBtn) {
            heatmapBtn.addEventListener('click', () => {
                mapState.heatmapVisible = !mapState.heatmapVisible;
                if (mapState.heatmapVisible) {
                    updateCountryHeatmap();
                    heatmapBtn.style.borderColor = 'var(--primary-accent)';
                    heatmapBtn.style.color = 'var(--primary-accent)';
                } else {
                    resetCountryColors();
                    heatmapBtn.style.borderColor = '';
                    heatmapBtn.style.color = '';
                }
            });
        }

        // Filter controls bar
        if (controlsBar) {
            controlsBar.innerHTML = `
                <div class="threat-filters">
                    <div class="filter-group">
                        <label>Severity Filter</label>
                        <div class="filter-buttons">
                            <button class="filter-btn active" data-severity="all">All</button>
                            <button class="filter-btn" data-severity="critical">
                                <span class="dot" style="background:#ef4444"></span> Critical
                            </button>
                            <button class="filter-btn" data-severity="high">
                                <span class="dot" style="background:#f59e0b"></span> High
                            </button>
                            <button class="filter-btn" data-severity="medium">
                                <span class="dot" style="background:#6366f1"></span> Medium
                            </button>
                            <button class="filter-btn" data-severity="low">
                                <span class="dot" style="background:#10b981"></span> Low
                            </button>
                        </div>
                    </div>
                    <div class="filter-group">
                        <label>Time Range</label>
                        <select id="map-time-range">
                            <option value="all">All Time</option>
                            <option value="1h">Last Hour</option>
                            <option value="24h">Last 24h</option>
                            <option value="7d">Last 7 Days</option>
                        </select>
                    </div>
                </div>`;

            // Severity filter buttons
            controlsBar.querySelectorAll('[data-severity]').forEach(btn => {
                btn.addEventListener('click', () => {
                    controlsBar.querySelectorAll('[data-severity]').forEach(b => b.classList.remove('active'));
                    btn.classList.add('active');
                    filterMarkersBySeverity(btn.dataset.severity);
                });
            });
        }
    }

    function filterMarkersBySeverity(severity) {
        if (!mapState.gMarkers) return;

        mapState.gMarkers.selectAll('circle[cursor="pointer"]')
            .transition().duration(300)
            .attr('opacity', function () {
                if (severity === 'all') return 1;
                const d = d3.select(this).datum();
                if (!d) return 1;
                const sev = severityLabel(d.score).toLowerCase();
                return sev === severity ? 1 : 0.08;
            });
    }

    function resetCountryColors() {
        if (mapState.countryShapes) {
            mapState.countryShapes
                .transition().duration(500)
                .attr('fill', '#1e2025');
        }
    }

    // ─── Public API ───────────────────────────────────────────────────────────
    return {
        init,
        addThreat,
        getState: () => mapState,
    };
})();

// Initialize when DOM is ready
document.addEventListener('DOMContentLoaded', () => {
    ThreatMap.init();
});