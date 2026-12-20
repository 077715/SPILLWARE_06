/* SPILLWARE Apache ECharts 5 & Three.js Forensic Visualizations
   Strictly renders from actual stored SQLite data; never fabricates empty charts. */
(function () {
  "use strict";

  var instances = [];
  var reducedMotion =
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  var themeRegistered = false;
  function registerChart(el) {
    if (!el || typeof window.echarts === "undefined") return null;
    if (!themeRegistered) {
      window.echarts.registerTheme("spillware_manrope", {
        textStyle: { fontFamily: "Manrope, system-ui, sans-serif" }
      });
      themeRegistered = true;
    }
    var chart = window.echarts.init(el, "spillware_manrope");
    instances.push(chart);
    return chart;
  }

  window.addEventListener("resize", function () {
    instances.forEach(function (c) {
      if (c && !c.isDisposed()) c.resize();
    });
  });

  var baseTooltip = {
    backgroundColor: "#ffffff",
    borderColor: "#f0d4e2",
    textStyle: { color: "#231120", fontSize: 12 },
    confine: true
  };

  // ------------------------------------------------------------------
  // 1. ECharts Force-Directed USB & Incident Graph (Investigation + Admin)
  // ------------------------------------------------------------------
  var graphEl = document.getElementById("incident-graph-canvas");
  var graphDataEl = document.getElementById("incident-graph-data");
  var parsedGraph = null;

  if (graphEl && graphDataEl) {
    try {
      parsedGraph = JSON.parse(graphDataEl.textContent || "{}");
      if (parsedGraph.has_data && Array.isArray(parsedGraph.nodes) && parsedGraph.nodes.length > 0) {
        var graphChart = registerChart(graphEl);
        if (graphChart) {
          var categories = [
            { name: "owner", itemStyle: { color: "#db2777", borderColor: "#9d174d", borderWidth: 2 } },
            { name: "file", itemStyle: { color: "#0284c7" } },
            { name: "event", itemStyle: { color: "#6e5266" } },
            { name: "usb", itemStyle: { color: "#d97706" } },
            { name: "incident", itemStyle: { color: "#dc2626", borderColor: "#231120", borderWidth: 2 } }
          ];
          var catMap = { owner: 0, file: 1, event: 2, usb: 3, incident: 4 };

          var ecNodes = parsedGraph.nodes.map(function (n) {
            var g = n.group || "event";
            return {
              id: n.id,
              name: n.label || n.id,
              category: catMap[g] !== undefined ? catMap[g] : 2,
              symbolSize: g === "incident" ? 32 : g === "owner" ? 28 : g === "usb" ? 26 : 20,
              tooltip: {
                formatter: function () {
                  return (
                    "<strong>" + (n.label || n.id).replace(/\n/g, " ") + "</strong><br/>" +
                    "<span style='color:#6e5266; white-space:pre-wrap;'>" + (n.title || "") + "</span>"
                  );
                }
              }
            };
          });

          var ecLinks = (parsedGraph.edges || []).map(function (e) {
            return {
              source: e.from,
              target: e.to,
              value: e.label || "",
              lineStyle: {
                color: e.dashes ? "#d97706" : "#db2777",
                type: e.dashes ? "dashed" : "solid",
                width: e.dashes ? 1.5 : 2,
                curveness: 0.12
              }
            };
          });

          graphChart.setOption({
            tooltip: Object.assign({ trigger: "item" }, baseTooltip),
            legend: [{
              data: categories.map(function (c) { return c.name.toUpperCase(); }),
              textStyle: { color: "#6e5266", fontSize: 11 },
              top: 6
            }],
            animationDurationUpdate: reducedMotion ? 0 : 750,
            series: [{
              type: "graph",
              layout: "force",
              roam: true,
              draggable: true,
              categories: categories.map(function (c) {
                return { name: c.name.toUpperCase(), itemStyle: c.itemStyle };
              }),
              data: ecNodes,
              links: ecLinks,
              edgeSymbol: ["none", "arrow"],
              edgeSymbolSize: [4, 9],
              label: { show: true, position: "bottom", color: "#231120", fontSize: 11 },
              edgeLabel: { show: true, formatter: "{c}", fontSize: 9, color: "#6e5266" },
              force: { repulsion: 190, edgeLength: [55, 105], gravity: 0.1 },
              emphasis: { focus: "adjacency", lineStyle: { width: 3.5 } }
            }]
          });
        }
      }
    } catch (_err) {
      // Safe fallback
    }
  }

  // Optional 3D Spatial Topology View for Real Incident Graph Data (Three.js)
  var view2dBtn = document.getElementById("graph-mode-2d");
  var view3dBtn = document.getElementById("graph-mode-3d");
  var graph3dEl = document.getElementById("incident-graph-3d-canvas");
  var threeInitialized = false;

  if (view2dBtn && view3dBtn && graph3dEl && parsedGraph && parsedGraph.has_data) {
    view2dBtn.addEventListener("click", function () {
      view2dBtn.classList.add("active");
      view3dBtn.classList.remove("active");
      graphEl.classList.remove("d-none");
      graph3dEl.classList.add("d-none");
    });

    view3dBtn.addEventListener("click", function () {
      view3dBtn.classList.add("active");
      view2dBtn.classList.remove("active");
      graphEl.classList.add("d-none");
      graph3dEl.classList.remove("d-none");
      if (!threeInitialized && typeof window.THREE !== "undefined") {
        threeInitialized = true;
        initGraph3D(graph3dEl, parsedGraph);
      }
    });
  }

  function initGraph3D(canvas, data) {
    var THREE = window.THREE;
    var renderer;
    try {
      renderer = new THREE.WebGLRenderer({ canvas: canvas, alpha: true, antialias: true });
    } catch (_e) {
      return;
    }
    var scene = new THREE.Scene();
    var camera = new THREE.PerspectiveCamera(46, 1, 0.1, 100);
    camera.position.set(0, 1.2, 9.2);

    function resize() {
      var w = canvas.parentElement ? canvas.parentElement.clientWidth : 520;
      var h = 280;
      renderer.setSize(w, h, false);
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
    }
    resize();

    scene.add(new THREE.AmbientLight(0xffffff, 0.9));
    var light = new THREE.PointLight(0xdb2777, 1.6, 30);
    light.position.set(4, 5, 6);
    scene.add(light);

    var group = new THREE.Group();
    scene.add(group);

    var colorByGroup = {
      owner: 0xdb2777,
      file: 0x0284c7,
      event: 0x6e5266,
      usb: 0xd97706,
      incident: 0xdc2626
    };

    var coords = {};
    var nLen = data.nodes.length;
    var nodeGeo = new THREE.SphereGeometry(0.24, 16, 16);
    data.nodes.forEach(function (n, idx) {
      var phi = Math.acos(1 - 2 * (idx + 0.5) / Math.max(1, nLen));
      var theta = Math.PI * (1 + Math.sqrt(5)) * idx;
      var r = 2.8;
      var vec = new THREE.Vector3(
        r * Math.sin(phi) * Math.cos(theta),
        r * Math.cos(phi) * 0.8,
        r * Math.sin(phi) * Math.sin(theta)
      );
      coords[n.id] = vec;
      var mat = new THREE.MeshStandardMaterial({
        color: colorByGroup[n.group] || 0xdb2777,
        roughness: 0.35,
        metalness: 0.25
      });
      var mesh = new THREE.Mesh(nodeGeo, mat);
      mesh.position.copy(vec);
      group.add(mesh);
    });

    var edgePts = [];
    (data.edges || []).forEach(function (e) {
      if (coords[e.from] && coords[e.to]) {
        edgePts.push(coords[e.from].x, coords[e.from].y, coords[e.from].z);
        edgePts.push(coords[e.to].x, coords[e.to].y, coords[e.to].z);
      }
    });
    if (edgePts.length) {
      var lGeo = new THREE.BufferGeometry();
      lGeo.setAttribute("position", new THREE.Float32BufferAttribute(edgePts, 3));
      group.add(new THREE.LineSegments(lGeo, new THREE.LineBasicMaterial({ color: 0xf472b6, transparent: true, opacity: 0.65 })));
    }

    var dragging = false;
    var lastX = 0;
    canvas.addEventListener("pointerdown", function (e) { dragging = true; lastX = e.clientX; });
    window.addEventListener("pointerup", function () { dragging = false; });
    canvas.addEventListener("pointermove", function (e) {
      if (!dragging) return;
      group.rotation.y += (e.clientX - lastX) * 0.01;
      lastX = e.clientX;
    });

    var rafId = 0;
    function tick() {
      if (!reducedMotion && !dragging) {
        group.rotation.y += 0.004;
      }
      renderer.render(scene, camera);
      if (!reducedMotion) rafId = window.requestAnimationFrame(tick);
    }
    tick();
    window.addEventListener("resize", resize);
    window.addEventListener("beforeunload", function () {
      if (rafId) window.cancelAnimationFrame(rafId);
      renderer.dispose();
    });
  }

  // ------------------------------------------------------------------
  // 2. ECharts Chronological LeakPath Scatter Timeline
  // ------------------------------------------------------------------
  var lpChartEl = document.getElementById("leakpath-echarts");
  var lpDataEl = document.getElementById("leakpath-echarts-data");
  if (lpChartEl && lpDataEl) {
    try {
      var tlItems = JSON.parse(lpDataEl.textContent || "[]");
      if (Array.isArray(tlItems) && tlItems.length > 0) {
        var lpChart = registerChart(lpChartEl);
        var laneIdx = { Observed: 0, Correlated: 1, Possible: 2, Confirmed: 3 };
        var laneColors = { Observed: "#0284c7", Correlated: "#db2777", Possible: "#d97706", Confirmed: "#be185d" };
        var points = tlItems.map(function (it) {
          return {
            value: [it.timestamp, laneIdx[it.honesty_label] !== undefined ? laneIdx[it.honesty_label] : 0],
            itemStyle: { color: laneColors[it.honesty_label] || "#0284c7" },
            meta: it
          };
        });
        lpChart.setOption({
          tooltip: Object.assign({
            trigger: "item",
            formatter: function (p) {
              var m = p.data.meta || {};
              return (
                "<strong>" + (m.title || "") + "</strong> (" + (m.honesty_label || "") + ")<br/>" +
                "<span style='color:#6e5266;'>" + (m.timestamp || "").slice(0, 19) + " UTC</span><br/>" +
                (m.summary || "")
              );
            }
          }, baseTooltip),
          grid: { left: 95, right: 24, top: 20, bottom: 52 },
          dataZoom: [{ type: "inside" }, { type: "slider", height: 18, bottom: 6, borderColor: "#f0d4e2", fillerColor: "rgba(219,39,119,0.12)" }],
          xAxis: {
            type: "time",
            axisLabel: { color: "#6e5266", fontSize: 10 },
            axisLine: { lineStyle: { color: "#f0d4e2" } }
          },
          yAxis: {
            type: "category",
            data: ["Observed", "Correlated", "Possible", "Confirmed"],
            axisLabel: { color: "#231120", fontSize: 11 },
            splitLine: { lineStyle: { color: "#f0d4e2", type: "dashed" } }
          },
          animationDuration: reducedMotion ? 0 : 700,
          series: [{ type: "scatter", symbolSize: 14, data: points }]
        });
      }
    } catch (_err) {
      // Safe fallback
    }
  }

  // ------------------------------------------------------------------
  // 3. ECharts Event Breakdown Bar Chart (Investigation & Owner Dashboard)
  // ------------------------------------------------------------------
  [
    { elId: "event-breakdown-chart", dataId: "event-breakdown-data" },
    { elId: "owner-activity-chart", dataId: "owner-activity-data" }
  ].forEach(function (cfg) {
    var el = document.getElementById(cfg.elId);
    var dEl = document.getElementById(cfg.dataId);
    if (!el || !dEl) return;
    try {
      var counts = JSON.parse(dEl.textContent || "{}");
      var keys = Object.keys(counts);
      if (keys.length === 0) return;
      var chart = registerChart(el);
      var barColors = {
        baseline: "#0284c7",
        created: "#db2777",
        modified: "#d97706",
        moved: "#be185d",
        deleted: "#dc2626"
      };
      chart.setOption({
        tooltip: Object.assign({ trigger: "axis" }, baseTooltip),
        grid: { left: 42, right: 16, top: 18, bottom: 32 },
        xAxis: {
          type: "category",
          data: keys.map(function (k) { return k.toUpperCase(); }),
          axisLabel: { color: "#6e5266", fontSize: 11 },
          axisLine: { lineStyle: { color: "#f0d4e2" } }
        },
        yAxis: {
          type: "value",
          minInterval: 1,
          axisLabel: { color: "#6e5266" },
          splitLine: { lineStyle: { color: "#f8e8f0" } }
        },
        animationDuration: reducedMotion ? 0 : 650,
        series: [{
          type: "bar",
          barMaxWidth: 42,
          data: keys.map(function (k) {
            return {
              value: counts[k],
              itemStyle: { color: barColors[k] || "#db2777", borderRadius: [6, 6, 0, 0] }
            };
          })
        }]
      });
    } catch (_err) {
      // Ignore
    }
  });

  // ------------------------------------------------------------------
  // 4. ECharts Time Integrity Drift Chart (Evidence Ledger)
  // ------------------------------------------------------------------
  var driftEl = document.getElementById("time-drift-chart");
  var driftDataEl = document.getElementById("time-drift-data");
  if (driftEl && driftDataEl) {
    try {
      var checks = JSON.parse(driftDataEl.textContent || "[]").slice().reverse();
      if (checks.length > 0) {
        var driftChart = registerChart(driftEl);
        driftChart.setOption({
          tooltip: Object.assign({ trigger: "axis" }, baseTooltip),
          grid: { left: 48, right: 16, top: 20, bottom: 36 },
          xAxis: {
            type: "category",
            data: checks.map(function (c) { return (c.recorded_at || "").slice(11, 19); }),
            axisLabel: { color: "#6e5266", fontSize: 10 },
            axisLine: { lineStyle: { color: "#f0d4e2" } }
          },
          yAxis: {
            type: "value",
            name: "Drift (s)",
            nameTextStyle: { color: "#6e5266", fontSize: 10 },
            axisLabel: { color: "#6e5266" },
            splitLine: { lineStyle: { color: "#f8e8f0" } }
          },
          animationDuration: reducedMotion ? 0 : 650,
          series: [{
            name: "Clock Drift (s)",
            type: "line",
            smooth: true,
            symbolSize: 8,
            lineStyle: { color: "#db2777", width: 2.5 },
            areaStyle: { color: "rgba(219, 39, 119, 0.1)" },
            data: checks.map(function (c) {
              return {
                value: c.drift_sec,
                itemStyle: { color: c.is_anomaly ? "#dc2626" : "#db2777" }
              };
            })
          }]
        });
      }
    } catch (_err) {
      // Ignore
    }
  }

  // ------------------------------------------------------------------
  // 5. ECharts Admin Owners Activity Matrix
  // ------------------------------------------------------------------
  var admChartEl = document.getElementById("admin-owners-chart");
  var admDataEl = document.getElementById("admin-owners-data");
  if (admChartEl && admDataEl) {
    try {
      var owners = JSON.parse(admDataEl.textContent || "[]");
      if (owners.length > 0) {
        var admChart = registerChart(admChartEl);
        admChart.setOption({
          tooltip: Object.assign({ trigger: "axis", axisPointer: { type: "shadow" } }, baseTooltip),
          legend: { textStyle: { color: "#6e5266", fontSize: 11 }, top: 4 },
          grid: { left: 45, right: 16, top: 34, bottom: 32 },
          xAxis: {
            type: "category",
            data: owners.map(function (o) { return "@" + o.username; }),
            axisLabel: { color: "#231120", fontSize: 11 },
            axisLine: { lineStyle: { color: "#f0d4e2" } }
          },
          yAxis: {
            type: "value",
            minInterval: 1,
            axisLabel: { color: "#6e5266" },
            splitLine: { lineStyle: { color: "#f8e8f0" } }
          },
          animationDuration: reducedMotion ? 0 : 700,
          series: [
            { name: "Files", type: "bar", data: owners.map(function (o) { return o.target_count; }), itemStyle: { color: "#0284c7" } },
            { name: "Events", type: "bar", data: owners.map(function (o) { return o.event_count; }), itemStyle: { color: "#db2777" } },
            { name: "CopyTrace", type: "bar", data: owners.map(function (o) { return o.copytrace_count; }), itemStyle: { color: "#d97706" } }
          ]
        });
      }
    } catch (_err) {
      // Ignore
    }
  }
})();
