/** @file Process resource charts adapted from uLogEventAudit3. */
(function () {
"use strict";

/** @brief Shared dashboard state; only one history request may be in flight. */
const resourceDashboard = {
    resolution: "3s", pending: false, timer: null, stopped: false, denied: false, initialized: false,
    intervals: {"3s": 3, "1m": 60, "60m": 3600},
    components: [
        {id: "daemon", label: "uFastAuthD3", color: "#2264c5"}
    ],
    metrics: [
        {id: "cpu", title: "CPU usage", unit: "%", fields: ["processCpuPercent"], maximum: 100},
        {id: "memory", title: "Resident memory", unit: "MiB", fields: ["residentMemoryBytes"], divisor: 1048576},
        {id: "systemcpu", title: "Host CPU", unit: "%", fields: ["systemCpuPercent"], maximum: 100},
        {id: "systemmemory", title: "Host RAM", unit: "%", fields: ["systemMemory.usedPercent"], maximum: 100},
        {id: "io", title: "Logical I/O", unit: "KiB/s", fields: ["processIO.readBytesPerSecond", "processIO.writeBytesPerSecond"], divisor: 1024},
        {id: "storage", title: "Storage I/O", unit: "KiB/s", fields: ["processIO.storageReadBytesPerSecond", "processIO.storageWriteBytesPerSecond"], divisor: 1024},
        {id: "threads", title: "Threads", unit: "", fields: ["threadCount"]},
        {id: "handles", title: "Open descriptors / handles", unit: "", fields: ["handleCount"]}
    ]
};

/** @brief Read a nested numeric measurement without coercing unavailable nulls to zero. */
function resourceValue(sample, field) {
    const value = field.split(".").reduce((current, key) => current?.[key], sample);
    return typeof value === "number" && Number.isFinite(value) ? value : null;
}

/** @brief Format a measurement for labels and accessible readouts. */
function resourceNumber(value, unit = "") {
    if (value === null || !Number.isFinite(value)) {
        return "Unavailable";
    }
    return value.toLocaleString(undefined, {maximumFractionDigits: 2}) + (unit ? " " + unit : "");
}

/** @brief Create an SVG element with fixed, application-owned attributes. */
function resourceSVG(tag, attributes = {}, content) {
    const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [name, value] of Object.entries(attributes)) {
        element.setAttribute(name, value);
    }
    if (content !== undefined) {
        element.textContent = content;
    }
    return element;
}

/** @brief Select the nearest real sample in a series for the pointer readout. */
function resourceNearest(points, timestamp) {
    return points.reduce((nearest, point) => !nearest || Math.abs(point.timestamp - timestamp) < Math.abs(nearest.timestamp - timestamp)
        ? point : nearest, null);
}

/** @brief Build aligned series using actual sample timestamps and gaps for missing values. */
function resourceChartSeries(components, metric) {
    return resourceDashboard.components.flatMap(component => {
        const history = components[component.id];
        const samples = history?.available && Array.isArray(history.samples) ? history.samples : [];
        return metric.fields.map((field, index) => ({
            label: component.label + (metric.fields.length > 1 ? (index === 0 ? " read" : " write") : ""),
            color: component.color, dashed: index > 0,
            interval: (history?.intervalSeconds || resourceDashboard.intervals[resourceDashboard.resolution]) * 1000,
            points: samples.filter(sample => Number.isFinite(sample.timestamp)).map(sample => ({
                timestamp: sample.timestamp,
                value: resourceValue(sample, field) === null ? null : resourceValue(sample, field) / (metric.divisor || 1)
            }))
        }));
    });
}

/** @brief Draw a responsive local SVG chart with shared time coordinates and a pointer readout. */
function resourceDrawChart(components, metric) {
    const svg = document.getElementById("resource-chart-" + metric.id);
    const readout = document.getElementById("resource-readout-" + metric.id);
    const series = resourceChartSeries(components, metric);
    const timestamps = series.flatMap(item => item.points.map(point => point.timestamp));
    const values = series.flatMap(item => item.points.filter(point => point.value !== null).map(point => point.value));
    const latest = timestamps.reduce((maximum, timestamp) => Math.max(maximum, timestamp), 0) || Date.now();
    const earliest = timestamps.reduce((minimum, timestamp) => Math.min(minimum, timestamp), latest);
    const start = Math.min(earliest, latest - resourceDashboard.intervals[resourceDashboard.resolution] * 1000);
    const maximum = metric.maximum || Math.max(1, values.reduce((max, value) => Math.max(max, value), 0) * 1.15);
    const plot = {left: 68, right: 644, top: 16, bottom: 196};
    const x = timestamp => plot.left + (timestamp - start) / (latest - start) * (plot.right - plot.left);
    const y = value => plot.bottom - value / maximum * (plot.bottom - plot.top);
    svg.replaceChildren(resourceSVG("title", {}, metric.title + ": uFastAuthD3"));
    for (let tick = 0; tick <= 4; ++tick) {
        const value = maximum * tick / 4;
        svg.append(resourceSVG("line", {x1: plot.left, x2: plot.right, y1: y(value), y2: y(value), class: "resource-gridline"}));
        svg.append(resourceSVG("text", {x: plot.left - 8, y: y(value) + 4, "text-anchor": "end"}, resourceNumber(value)));
    }
    for (let tick = 0; tick <= 2; ++tick) {
        const timestamp = start + (latest - start) * tick / 2;
        const options = resourceDashboard.resolution === "60m"
            ? {month: "short", day: "numeric", hour: "2-digit", minute: "2-digit"}
            : {hour: "2-digit", minute: "2-digit", ...(resourceDashboard.resolution === "3s" ? {second: "2-digit"} : {})};
        svg.append(resourceSVG("text", {x: x(timestamp), y: 224, "text-anchor": tick === 0 ? "start" : tick === 2 ? "end" : "middle"},
            new Date(timestamp).toLocaleString(undefined, options)));
    }
    for (const item of series) {
        let path = "", previous = null;
        for (const point of item.points) {
            if (point.value === null) {
                previous = null;
                continue;
            }
            const connected = previous && point.timestamp - previous.timestamp <= item.interval * 1.75
                && point.timestamp > previous.timestamp;
            path += (connected ? "L" : "M") + x(point.timestamp).toFixed(2) + " " + y(point.value).toFixed(2) + " ";
            previous = point;
        }
        const line = resourceSVG("path", {d: path, fill: "none", stroke: item.color, "stroke-width": 2,
            "stroke-dasharray": item.dashed ? "6 4" : "none", "vector-effect": "non-scaling-stroke"});
        line.append(resourceSVG("title", {}, item.label));
        svg.append(line);
        const last = item.points.at(-1);
        if (last?.value !== null && last?.value !== undefined) {
            svg.append(resourceSVG("circle", {cx: x(last.timestamp), cy: y(last.value), r: 3, fill: item.color}));
        }
    }
    if (values.length === 0) {
        svg.append(resourceSVG("text", {x: 356, y: 105, "text-anchor": "middle"}, "Waiting for available measurements"));
    }
    const cursor = resourceSVG("line", {x1: plot.left, x2: plot.left, y1: plot.top, y2: plot.bottom,
        class: "resource-cursor", visibility: "hidden"});
    svg.append(cursor);
    /** @brief Report the closest actual values, including missing intervals and unavailable fields. */
    function describe(timestamp) {
        readout.textContent = new Date(timestamp).toLocaleString() + " · " + series.map(item => {
            const point = resourceNearest(item.points, timestamp);
            const value = point && Math.abs(point.timestamp - timestamp) <= item.interval * 0.75 ? point.value : null;
            return item.label + ": " + resourceNumber(value, metric.unit);
        }).join(" · ");
    }
    describe(latest);
    let inspected = latest;
    // Keyboard users can inspect the same measurements as pointer users.
    svg.onkeydown = event => {
        if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) {
            return;
        }
        event.preventDefault();
        const times = [...new Set(timestamps)].sort((left, right) => left - right);
        const current = times.indexOf(inspected);
        const index = event.key === "Home" ? 0 : event.key === "End" ? times.length - 1
            : Math.max(0, Math.min(times.length - 1, current + (event.key === "ArrowLeft" ? -1 : 1)));
        inspected = times[index] ?? latest;
        describe(inspected);
    };
    svg.onpointermove = event => {
        const bounds = svg.getBoundingClientRect();
        const position = Math.max(plot.left, Math.min(plot.right, (event.clientX - bounds.left) / bounds.width * 660));
        cursor.setAttribute("x1", position);
        cursor.setAttribute("x2", position);
        cursor.setAttribute("visibility", "visible");
        describe(start + (position - plot.left) / (plot.right - plot.left) * (latest - start));
    };
    svg.onpointerleave = () => {
        cursor.setAttribute("visibility", "hidden");
        describe(latest);
    };
}

/** @brief Format process/host uptime without treating zero seconds as a missing counter. */
function resourceUptime(seconds) {
    if (typeof seconds !== "number" || !Number.isFinite(seconds)) {
        return "Unavailable";
    }
    return Math.floor(seconds / 86400) + "d " + Math.floor(seconds % 86400 / 3600) + "h " + Math.floor(seconds % 3600 / 60) + "m";
}

/** @brief Update per-process health and OS details; disconnected histories are never plotted. */
function resourceRender(response) {
    const components = response.components || {};
    const unavailable = [];
    for (const component of resourceDashboard.components) {
        const history = components[component.id];
        const latest = history?.available ? history.latest : null;
        const status = document.getElementById("resource-status-" + component.id);
        const stale = latest && Date.now() - latest.timestamp > history.intervalSeconds * 2000 + 5000;
        status.textContent = !history?.available ? "Unavailable" : !history.running ? "Sensor stopped" : stale ? "Stale samples" : latest ? "Sensing" : "Starting sensor";
        status.dataset.state = !history?.available || !history.running || stale ? "error" : "ready";
        if (!history?.available || !history.running || stale) {
            unavailable.push(component.label);
        }
        const details = document.getElementById("resource-details-" + component.id);
        details.replaceChildren();
        const fields = [
            ["PID", latest ? resourceNumber(latest.processId) : "Unavailable"],
            ["Process uptime", resourceUptime(latest?.processUptimeSeconds)],
            ["CPU", resourceNumber(resourceValue(latest, "processCpuPercent"), "%")],
            ["Resident memory", resourceNumber(latest?.residentMemoryBytes == null ? null : latest.residentMemoryBytes / 1048576, "MiB")],
            ["Peak memory", resourceNumber(latest?.peakResidentMemoryBytes == null ? null : latest.peakResidentMemoryBytes / 1048576, "MiB")],
            ["Virtual memory", resourceNumber(latest?.virtualMemoryBytes == null ? null : latest.virtualMemoryBytes / 1048576, "MiB")],
            ["Threads", resourceNumber(resourceValue(latest, "threadCount"))],
            ["Open descriptors / handles", resourceNumber(resourceValue(latest, "handleCount"))],
            ["Host CPU", resourceNumber(resourceValue(latest, "systemCpuPercent"), "%")],
            ["Host RAM used", resourceNumber(resourceValue(latest, "systemMemory.usedPercent"), "%")],
            ["Host RAM total", resourceNumber(latest?.systemMemory?.totalBytes == null ? null : latest.systemMemory.totalBytes / 1073741824, "GiB")],
            ["Logical processors", resourceNumber(resourceValue(latest, "logicalProcessorCount"))],
            ["Host uptime", resourceUptime(latest?.systemUptimeSeconds)]
        ];
        for (const [label, value] of fields) {
            const term = document.createElement("dt"), description = document.createElement("dd");
            term.textContent = label;
            description.textContent = value;
            details.append(term, description);
        }
        document.getElementById("resource-samples-" + component.id).textContent = history?.available
            ? (history.samples?.length || 0) + " / " + history.capacity + " samples · latest "
                + (latest ? new Date(latest.timestamp).toLocaleString() : "pending") : "History unavailable";
    }
    for (const metric of resourceDashboard.metrics) {
        resourceDrawChart(components, metric);
    }
    document.getElementById("resource-message").textContent = unavailable.length
        ? "The resource sensor is unavailable, stopped or stale. Displayed measurements may be out of date."
        : "Live OS measurements. CPU is a percentage of total host capacity. I/O rates cover the selected interval; dashed lines show writes.";
}

/** @brief Fetch one history, discard obsolete responses and avoid overlapping requests. */
async function resourceRefresh() {
    clearTimeout(resourceDashboard.timer);
    if (resourceDashboard.stopped || resourceDashboard.denied || resourceDashboard.pending) {
        return;
    }
    if (document.hidden) {
        return;
    }
    const resolution = resourceDashboard.resolution;
    const root = document.getElementById("resource-dashboard");
    const feedback = document.getElementById("resource-error");
    const refresh = document.getElementById("resource-refresh");
    resourceDashboard.pending = true;
    refresh.disabled = true;
    root.setAttribute("aria-busy", "true");
    let failed = false;
    try {
        const history = await $.ajax({url: "/api/v1/getResourceHistory", type: "GET",
            data: JSON.stringify({resolution}), dataType: "json", timeout: 15000});
        if (resolution !== resourceDashboard.resolution || resourceDashboard.stopped) {
            return;
        }
        if (history?.resolution !== resolution || !Array.isArray(history.samples)
            || !Number.isInteger(history.intervalSeconds) || history.intervalSeconds < 1 || history.intervalSeconds > 86400
            || typeof history.running !== "boolean" || !Number.isInteger(history.capacity) || history.capacity < 1
            || !(history.latest === null || (history.latest && Number.isFinite(history.latest.timestamp)))
            || !history.samples.every(sample => sample && Number.isFinite(sample.timestamp))) {
            throw new Error("Incomplete resource history");
        }
        resourceDashboard.intervals[resolution] = history.intervalSeconds;
        const option = document.querySelector(`#resource-resolution option[value="${resolution}"]`);
        option.textContent = `${{"3s": "Fast", "1m": "Medium", "60m": "Long"}[resolution]} · ${history.intervalSeconds} s`;
        resourceRender({components: {daemon: {...history, available: true}}});
        root.classList.remove("resource-stale");
        feedback.hidden = true;
    } catch (error) {
        if (resourceDashboard.stopped) {
            return;
        }
        resourceDashboard.denied = error.status === 401 || error.status === 403;
        if (resolution !== resourceDashboard.resolution && !resourceDashboard.denied) {
            return;
        }
        failed = true;
        root.classList.add("resource-stale");
        feedback.textContent = resourceDashboard.denied
            ? "Performance access requires configuration read permission (CONFIG_READ)."
            : error.responseJSON?.error === "resources_disabled" ? error.responseJSON.message
            : "Measurements could not be updated. Displayed data may be out of date. Retrying automatically; use Refresh to try now.";
        feedback.hidden = false;
        document.getElementById("resource-message").textContent = "Live measurements unavailable.";
        const status = document.getElementById("resource-status-daemon");
        status.textContent = "Unavailable";
        status.dataset.state = "error";
    } finally {
        resourceDashboard.pending = false;
        refresh.disabled = resourceDashboard.denied;
        root.setAttribute("aria-busy", "false");
        if (!resourceDashboard.stopped && !resourceDashboard.denied) {
            const delay = resolution !== resourceDashboard.resolution ? 0
                : failed ? 10000 : Math.min(60, resourceDashboard.intervals[resolution]) * 1000;
            resourceDashboard.timer = setTimeout(resourceRefresh, delay);
        }
    }
}

/** @brief Bind controls once the existing cookie refresh flow is ready. */
function resourceReady() {
    if (!document.getElementById("resource-dashboard") || resourceDashboard.initialized) {
        return;
    }
    resourceDashboard.initialized = true;
    document.getElementById("resource-resolution").addEventListener("change", event => {
        resourceDashboard.resolution = event.target.value;
        // Clear the previous resolution so the selected interval always matches its charts.
        resourceRender({components: {}});
        document.getElementById("resource-message").textContent = "Loading selected resolution…";
        resourceRefresh();
    });
    document.getElementById("resource-refresh").addEventListener("click", resourceRefresh);
    document.addEventListener("visibilitychange", () => {
        if (!document.hidden) {
            resourceRefresh();
        }
    });
    window.addEventListener("pagehide", () => {
        resourceDashboard.stopped = true;
        clearTimeout(resourceDashboard.timer);
    });
    window.addEventListener("pageshow", event => {
        if (event.persisted) {
            resourceDashboard.stopped = false;
            resourceRefresh();
        }
    });
    resourceRefresh();
}

ufad3SessionReady.then(resourceReady);
}());
