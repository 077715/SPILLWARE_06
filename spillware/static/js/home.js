/* SPILLWARE Futuristic Homepage:
   1. Interactive 3D Three.js Digital File Trail visualization
   2. 5-Stage "Every leak leaves a footprint." animated sequence
   3. Interactive Problem vs Solution morph toggle
   4. Horizontal 3D-perspective Feature Showcase Carousel with swipe & hover-pause
   5. Discreet Footer Administrator Access modal controller */
(function () {
  "use strict";

  var reducedMotion =
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // ------------------------------------------------------------------
  // 0. GETLAYERS-STYLE 3D SCROLL WEBGL BACKDROP (Three.js + Scroll)
  // ------------------------------------------------------------------
  var bgCanvas = document.getElementById("scroll-3d-backdrop");
  if (bgCanvas && typeof window.THREE !== "undefined") {
    try {
      var BG_THREE = window.THREE;
      var bgRenderer = new BG_THREE.WebGLRenderer({ canvas: bgCanvas, alpha: true, antialias: true });
      var bgScene = new BG_THREE.Scene();
      var bgCam = new BG_THREE.PerspectiveCamera(55, 1, 0.1, 120);
      bgCam.position.set(0, 0, 18);

      var resizeBg = function () {
        var w = window.innerWidth || 1200;
        var h = window.innerHeight || 800;
        bgRenderer.setSize(w, h, false);
        bgRenderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));
        bgCam.aspect = w / h;
        bgCam.updateProjectionMatrix();
      };
      resizeBg();

      var tunnelGroup = new BG_THREE.Group();
      bgScene.add(tunnelGroup);

      // Layered 3D depth rings + floating forensic particles through Z-space
      for (var r = 0; r < 7; r++) {
        var ring = new BG_THREE.Mesh(
          new BG_THREE.TorusGeometry(6.5 + (r % 2) * 1.4, 0.015, 8, 64),
          new BG_THREE.MeshBasicMaterial({
            color: r % 3 === 0 ? 0xb8ff3b : r % 3 === 1 ? 0x19646e : 0xff6b2c,
            transparent: true,
            opacity: 0.22
          })
        );
        ring.position.z = -r * 8;
        tunnelGroup.add(ring);
      }

      var starCount = 180;
      var starPos = new Float32Array(starCount * 3);
      for (var s = 0; s < starCount; s++) {
        starPos[s * 3] = (Math.random() - 0.5) * 28;
        starPos[s * 3 + 1] = (Math.random() - 0.5) * 18;
        starPos[s * 3 + 2] = -Math.random() * 58 + 10;
      }
      var starGeo = new BG_THREE.BufferGeometry();
      starGeo.setAttribute("position", new BG_THREE.BufferAttribute(starPos, 3));
      tunnelGroup.add(new BG_THREE.Points(starGeo, new BG_THREE.PointsMaterial({
        color: 0xb8ff3b, size: 0.08, transparent: true, opacity: 0.48
      })));

      var scrollRatio = 0;
      var updateScrollRatio = function () {
        var maxScroll = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
        scrollRatio = Math.min(1, Math.max(0, window.scrollY / maxScroll));
      };
      window.addEventListener("scroll", updateScrollRatio, { passive: true });
      updateScrollRatio();

      var bgRaf = 0;
      var renderBg = function () {
        var targetZ = 18 - scrollRatio * 42;
        bgCam.position.z += (targetZ - bgCam.position.z) * 0.08;
        if (!reducedMotion) {
          tunnelGroup.rotation.z += 0.0008;
          tunnelGroup.rotation.y = (scrollRatio - 0.5) * 0.35;
        }
        bgRenderer.render(bgScene, bgCam);
        if (!reducedMotion) {
          bgRaf = window.requestAnimationFrame(renderBg);
        }
      };
      renderBg();
      window.addEventListener("resize", resizeBg);
      window.addEventListener("beforeunload", function () {
        if (bgRaf) window.cancelAnimationFrame(bgRaf);
        window.removeEventListener("scroll", updateScrollRatio);
        window.removeEventListener("resize", resizeBg);
        bgRenderer.dispose();
      });
    } catch (_err) {
      // Safe WebGL fallback
    }
  }

  // ------------------------------------------------------------------
  // 1. HERO INTERACTIVE 3D FILE TRAIL (Three.js)
  // ------------------------------------------------------------------
  var heroCanvas = document.getElementById("hero-trail-canvas");
  if (heroCanvas && typeof window.THREE !== "undefined") {
    try {
      var THREE = window.THREE;
      var renderer = new THREE.WebGLRenderer({ canvas: heroCanvas, alpha: true, antialias: true });
      var scene = new THREE.Scene();
      var camera = new THREE.PerspectiveCamera(44, 1, 0.1, 100);
      camera.position.set(0, 1.4, 11.5);

      var resizeHero = function () {
        var parent = heroCanvas.parentElement;
        if (!parent) return;
        var w = parent.clientWidth || 560;
        var h = parent.clientHeight || 460;
        renderer.setSize(w, h, false);
        renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
      };
      resizeHero();

      // Lighting for dimensional depth
      scene.add(new THREE.AmbientLight(0xdbeafe, 0.7));
      var tealLight = new THREE.PointLight(0x22d3ee, 2.2, 24);
      tealLight.position.set(-4, 4, 6);
      scene.add(tealLight);
      var orangeLight = new THREE.PointLight(0xff6b2c, 2.0, 22);
      orangeLight.position.set(5, -3, 5);
      scene.add(orangeLight);

      var rig = new THREE.Group();
      scene.add(rig);

      // Network path spline through 5 forensic nodes
      var nodeVectors = [
        new THREE.Vector3(-4.2, -1.6, 0.8),
        new THREE.Vector3(-2.0, 1.5, -1.0),
        new THREE.Vector3(0.2, -0.4, 1.4),
        new THREE.Vector3(2.4, 1.7, -0.6),
        new THREE.Vector3(4.3, -1.1, 0.9)
      ];
      var curve = new THREE.CatmullRomCurve3(nodeVectors, false);
      var tubeGeom = new THREE.TubeGeometry(curve, 80, 0.032, 8, false);
      var tubeMat = new THREE.MeshBasicMaterial({ color: 0x19646e, transparent: true, opacity: 0.72 });
      rig.add(new THREE.Mesh(tubeGeom, tubeMat));

      // Nodes + glowing outer rings
      var nodeGeo = new THREE.IcosahedronGeometry(0.28, 1);
      var ringGeo = new THREE.RingGeometry(0.4, 0.46, 24);
      nodeVectors.forEach(function (vec, idx) {
        var isLast = idx === nodeVectors.length - 1;
        var mat = new THREE.MeshStandardMaterial({
          color: isLast ? 0xff6b2c : 0xb8ff3b,
          emissive: isLast ? 0x6b2005 : 0x264004,
          roughness: 0.3,
          metalness: 0.5
        });
        var nodeMesh = new THREE.Mesh(nodeGeo, mat);
        nodeMesh.position.copy(vec);
        rig.add(nodeMesh);

        var ringMesh = new THREE.Mesh(
          ringGeo,
          new THREE.MeshBasicMaterial({ color: isLast ? 0xff6b2c : 0x38bdf8, side: THREE.DoubleSide, transparent: true, opacity: 0.5 })
        );
        ringMesh.position.copy(vec);
        rig.add(ringMesh);
      });

      // Cross-lattice connections for network depth
      var latticePts = [];
      for (var i = 0; i < nodeVectors.length; i++) {
        for (var j = i + 2; j < nodeVectors.length; j++) {
          latticePts.push(nodeVectors[i].x, nodeVectors[i].y, nodeVectors[i].z);
          latticePts.push(nodeVectors[j].x, nodeVectors[j].y, nodeVectors[j].z);
        }
      }
      var latGeo = new THREE.BufferGeometry();
      latGeo.setAttribute("position", new THREE.Float32BufferAttribute(latticePts, 3));
      rig.add(new THREE.LineSegments(latGeo, new THREE.LineBasicMaterial({ color: 0x374b54, transparent: true, opacity: 0.45 })));

      // Travelling Digital File Object (Glowing Octahedron + Inner Core)
      var filePacket = new THREE.Group();
      var outerBox = new THREE.Mesh(
        new THREE.BoxGeometry(0.46, 0.58, 0.14),
        new THREE.MeshStandardMaterial({ color: 0xf4f1ea, emissive: 0x22d3ee, emissiveIntensity: 0.45, roughness: 0.2 })
      );
      var wireFrame = new THREE.Mesh(
        new THREE.BoxGeometry(0.56, 0.68, 0.24),
        new THREE.MeshBasicMaterial({ color: 0xb8ff3b, wireframe: true })
      );
      filePacket.add(outerBox, wireFrame);
      rig.add(filePacket);

      // Visible Evidence Trail Particles following the file
      var trailCount = 34;
      var trailPositions = new Float32Array(trailCount * 3);
      var trailGeo = new THREE.BufferGeometry();
      trailGeo.setAttribute("position", new THREE.BufferAttribute(trailPositions, 3));
      var trailPoints = new THREE.Points(
        trailGeo,
        new THREE.PointsMaterial({ color: 0xb8ff3b, size: 0.13, transparent: true, opacity: 0.88 })
      );
      rig.add(trailPoints);

      // Ambient floating telemetry dust + dimensional orbital rings
      var orbitRing = new THREE.Mesh(
        new THREE.TorusGeometry(4.6, 0.018, 12, 80),
        new THREE.MeshBasicMaterial({ color: 0x19646e, transparent: true, opacity: 0.45 })
      );
      orbitRing.rotation.x = Math.PI / 2.6;
      rig.add(orbitRing);
      var orbitRing2 = new THREE.Mesh(
        new THREE.TorusGeometry(3.4, 0.015, 12, 64),
        new THREE.MeshBasicMaterial({ color: 0xb8ff3b, transparent: true, opacity: 0.28 })
      );
      orbitRing2.rotation.y = Math.PI / 3;
      rig.add(orbitRing2);

      var dustCount = 85;
      var dustPos = new Float32Array(dustCount * 3);
      for (var d = 0; d < dustCount; d++) {
        dustPos[d * 3] = (Math.random() - 0.5) * 12;
        dustPos[d * 3 + 1] = (Math.random() - 0.5) * 7;
        dustPos[d * 3 + 2] = (Math.random() - 0.5) * 6;
      }
      var dustGeo = new THREE.BufferGeometry();
      dustGeo.setAttribute("position", new THREE.BufferAttribute(dustPos, 3));
      rig.add(new THREE.Points(dustGeo, new THREE.PointsMaterial({ color: 0x9aa5ad, size: 0.055, transparent: true, opacity: 0.45 })));

      // Interactive pointer parallax
      var pointerX = 0;
      var pointerY = 0;
      heroCanvas.parentElement.addEventListener("pointermove", function (evt) {
        var rect = heroCanvas.getBoundingClientRect();
        pointerX = ((evt.clientX - rect.left) / rect.width - 0.5) * 0.45;
        pointerY = ((evt.clientY - rect.top) / rect.height - 0.5) * 0.3;
      });

      var progress = 0;
      var rafId = 0;
      var renderScene = function () {
        if (!reducedMotion) {
          progress = (progress + 0.0028) % 1;
        } else {
          progress = 0.52;
        }

        var pos = curve.getPointAt(progress);
        filePacket.position.copy(pos);
        filePacket.rotation.y += reducedMotion ? 0 : 0.025;
        filePacket.rotation.x += reducedMotion ? 0 : 0.012;

        // Update trailing particle positions behind filePacket
        for (var t = 0; t < trailCount; t++) {
          var backT = (progress - t * 0.009 + 1) % 1;
          var tp = curve.getPointAt(backT);
          trailPositions[t * 3] = tp.x;
          trailPositions[t * 3 + 1] = tp.y;
          trailPositions[t * 3 + 2] = tp.z;
        }
        trailGeo.attributes.position.needsUpdate = true;

        rig.rotation.y += (pointerX - rig.rotation.y) * 0.05;
        rig.rotation.x += (-pointerY - rig.rotation.x) * 0.05;
        renderer.render(scene, camera);

        if (!reducedMotion) {
          rafId = window.requestAnimationFrame(renderScene);
        }
      };

      renderScene();
      window.addEventListener("resize", resizeHero);
      window.addEventListener("beforeunload", function () {
        if (rafId) window.cancelAnimationFrame(rafId);
        window.removeEventListener("resize", resizeHero);
        renderer.dispose();
      });
    } catch (_err) {
      // Safe fallback if WebGL unavailable
    }
  }

  // ------------------------------------------------------------------
  // 2. "EVERY LEAK LEAVES A FOOTPRINT." 5-STAGE VISUAL SEQUENCE
  // ------------------------------------------------------------------
  var stagesMeta = [
    {
      tag: "STAGE 01 // MONITOR",
      metric: "WATCHDOG STREAM ACTIVE",
      caption: "Watchdog observes real-time create, modify, move, and delete events inside owner-selected confidential paths.",
      lineEnd: 55
    },
    {
      tag: "STAGE 02 // TRACE",
      metric: "COPYTRACE + USB CORRELATION",
      caption: "Connects source file activity, Windows removable USB mounts, and destination files where evidence supports correlation.",
      lineEnd: 175
    },
    {
      tag: "STAGE 03 // VERIFY",
      metric: "SHA-256 + LEDGER CHAIN INTACT",
      caption: "Computes SHA-256 digests, checks monotonic clock consistency, and anchors entries in the tamper-evident ledger.",
      lineEnd: 295
    },
    {
      tag: "STAGE 04 // INVESTIGATE",
      metric: "LEAKPATH + INCIDENT GRAPH",
      caption: "Reconstructs chronological LeakPath timelines and NetworkX relationship maps with explicit Honesty Labels.",
      lineEnd: 415
    },
    {
      tag: "STAGE 05 // REPORT",
      metric: "PDF + HTML EVIDENCE DOSSIER",
      caption: "Generates verifiable ReportLab PDF and HTML reports detailing hashes, findings, confidence explanations, and gaps.",
      lineEnd: 535
    }
  ];

  var stageBtns = document.querySelectorAll("#footprint-stages .sw-stage-btn");
  var fpActiveLine = document.getElementById("fp-active-line");
  var stageTag = document.getElementById("stage-hud-tag");
  var stageMetric = document.getElementById("stage-hud-metric");
  var stageCaption = document.getElementById("stage-hud-caption");
  var fpNodes = document.querySelectorAll("#footprint-svg .fp-node");

  function setActiveStage(idx) {
    var meta = stagesMeta[idx] || stagesMeta[0];
    stageBtns.forEach(function (btn, i) {
      btn.classList.toggle("active", i === idx);
    });
    fpNodes.forEach(function (node, i) {
      var circle = node.querySelector("circle");
      var texts = node.querySelectorAll("text");
      var active = i <= idx;
      var current = i === idx;
      if (circle) {
        circle.setAttribute("fill", current ? "#0f3a40" : active ? "#151d21" : "#11171a");
        circle.setAttribute("stroke", current ? "#b8ff3b" : active ? "#ff6b2c" : "#374b54");
        circle.setAttribute("stroke-width", current ? "3" : "2");
        if (current && !reducedMotion && typeof window.gsap !== "undefined") {
          window.gsap.fromTo(circle, { attr: { r: 20 } }, { attr: { r: 25 }, duration: 0.35, ease: "back.out(2)" });
        }
      }
      texts.forEach(function (t) {
        t.setAttribute("fill", current ? "#f4f1ea" : active ? "#cbd4da" : "#6c7982");
      });
    });
    if (fpActiveLine) {
      fpActiveLine.setAttribute("d", "M55 78 L" + meta.lineEnd + " 78");
    }
    if (typeof window.__setFootprint3DStage === "function") {
      window.__setFootprint3DStage(idx);
    }
    if (stageTag) stageTag.textContent = meta.tag;
    if (stageMetric) stageMetric.textContent = meta.metric;
    if (stageCaption) {
      stageCaption.textContent = meta.caption;
      if (!reducedMotion && typeof window.gsap !== "undefined") {
        window.gsap.fromTo(stageCaption, { opacity: 0.4, y: 6 }, { opacity: 1, y: 0, duration: 0.28, ease: "power2.out" });
      }
    }
  }

  stageBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      setActiveStage(Number(btn.dataset.stage || 0));
    });
  });

  // 2b. Compact 3D Forensic Verification Core inside "Every leak leaves a footprint."
  var fp3dCanvas = document.getElementById("footprint-3d-canvas");
  if (fp3dCanvas && typeof window.THREE !== "undefined") {
    try {
      var T3 = window.THREE;
      var fpRenderer = new T3.WebGLRenderer({ canvas: fp3dCanvas, alpha: true, antialias: true });
      var fpScene = new T3.Scene();
      var fpCam = new T3.PerspectiveCamera(42, 1, 0.1, 50);
      fpCam.position.set(0, 0.4, 5.2);

      var resizeFp3d = function () {
        var w = fp3dCanvas.parentElement ? fp3dCanvas.parentElement.clientWidth - 44 : 460;
        fpRenderer.setSize(Math.max(240, w), 140, false);
        fpRenderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
        fpCam.aspect = Math.max(240, w) / 140;
        fpCam.updateProjectionMatrix();
      };
      resizeFp3d();

      fpScene.add(new T3.AmbientLight(0xf4f1ea, 0.9));
      var fpLight = new T3.PointLight(0xb8ff3b, 1.8, 16);
      fpLight.position.set(2.5, 2.5, 4);
      fpScene.add(fpLight);

      var coreGroup = new T3.Group();
      fpScene.add(coreGroup);
      var coreMat = new T3.MeshStandardMaterial({ color: 0x38bdf8, wireframe: true });
      var coreMesh = new T3.Mesh(new T3.OctahedronGeometry(0.95, 1), coreMat);
      var outerTorus = new T3.Mesh(
        new T3.TorusGeometry(1.55, 0.03, 12, 48),
        new T3.MeshBasicMaterial({ color: 0xb8ff3b, transparent: true, opacity: 0.7 })
      );
      var innerTorus = new T3.Mesh(
        new T3.TorusGeometry(1.25, 0.025, 12, 40),
        new T3.MeshBasicMaterial({ color: 0xff6b2c, transparent: true, opacity: 0.65 })
      );
      innerTorus.rotation.x = Math.PI / 2.2;
      coreGroup.add(coreMesh, outerTorus, innerTorus);

      var stageColors = [0x38bdf8, 0xfbbf24, 0xb8ff3b, 0x19646e, 0xff6b2c];
      window.__setFootprint3DStage = function (idx) {
        coreMat.color.setHex(stageColors[idx] || 0xb8ff3b);
        coreGroup.rotation.y += 0.6;
      };

      var fpRaf = 0;
      var tickFp = function () {
        if (!reducedMotion) {
          coreMesh.rotation.y += 0.012;
          outerTorus.rotation.z += 0.008;
          innerTorus.rotation.y -= 0.01;
        }
        fpRenderer.render(fpScene, fpCam);
        if (!reducedMotion) fpRaf = window.requestAnimationFrame(tickFp);
      };
      tickFp();
      window.addEventListener("resize", resizeFp3d);
      window.addEventListener("beforeunload", function () {
        if (fpRaf) window.cancelAnimationFrame(fpRaf);
        window.removeEventListener("resize", resizeFp3d);
        fpRenderer.dispose();
      });
    } catch (_e) {
      // Safe fallback
    }
  }

  // ------------------------------------------------------------------
  // 3. PROBLEM VS SOLUTION INTERACTIVE TOGGLE
  // ------------------------------------------------------------------
  var pvsBtns = document.querySelectorAll(".sw-pvs-btn");
  var probView = document.getElementById("pvs-problem-view");
  var solView = document.getElementById("pvs-solution-view");
  pvsBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var mode = btn.dataset.mode;
      pvsBtns.forEach(function (b) { b.classList.toggle("active", b === btn); });
      if (probView && solView) {
        var showingEl = mode === "problem" ? probView : solView;
        probView.classList.toggle("d-none", mode !== "problem");
        solView.classList.toggle("d-none", mode !== "solution");
        if (!reducedMotion && typeof window.gsap !== "undefined") {
          window.gsap.fromTo(showingEl, { opacity: 0, y: 10 }, { opacity: 1, y: 0, duration: 0.32, ease: "power2.out" });
        }
      }
    });
  });

  // ------------------------------------------------------------------
  // 4. HORIZONTAL 3D PRODUCT FEATURE SHOWCASE CAROUSEL
  // ------------------------------------------------------------------
  var track = document.getElementById("showcase-track");
  var viewport = document.getElementById("showcase-viewport");
  var slides = track ? Array.from(track.querySelectorAll(".sw-showcase-slide")) : [];
  var dotsWrap = document.getElementById("showcase-dots");
  var prevBtn = document.getElementById("showcase-prev");
  var nextBtn = document.getElementById("showcase-next");

  if (track && slides.length > 0) {
    var currentSlide = 0;
    var paused = false;
    var autoTimer = null;

    if (dotsWrap) {
      slides.forEach(function (_s, idx) {
        var dot = document.createElement("button");
        dot.type = "button";
        dot.className = "sw-showcase-dot" + (idx === 0 ? " active" : "");
        dot.setAttribute("aria-label", "Go to feature slide " + (idx + 1));
        dot.addEventListener("click", function () { goSlide(idx); });
        dotsWrap.appendChild(dot);
      });
    }

    function goSlide(idx) {
      currentSlide = (idx + slides.length) % slides.length;
      slides.forEach(function (s, i) {
        s.classList.toggle("active", i === currentSlide);
      });
      if (dotsWrap) {
        Array.from(dotsWrap.children).forEach(function (d, i) {
          d.classList.toggle("active", i === currentSlide);
        });
      }
      var activeEl = slides[currentSlide];
      var vpWidth = viewport ? viewport.clientWidth : window.innerWidth;
      var slideOffset = activeEl.offsetLeft - (vpWidth - activeEl.offsetWidth) / 2;
      track.style.transform = "translateX(" + (-Math.max(0, slideOffset)) + "px)";
    }

    slides.forEach(function (s, idx) {
      s.addEventListener("click", function () { goSlide(idx); });
    });
    if (prevBtn) prevBtn.addEventListener("click", function () { goSlide(currentSlide - 1); });
    if (nextBtn) nextBtn.addEventListener("click", function () { goSlide(currentSlide + 1); });

    // Pause autoplay on hover or focus
    if (viewport) {
      viewport.addEventListener("mouseenter", function () { paused = true; });
      viewport.addEventListener("mouseleave", function () { paused = false; });
      viewport.addEventListener("focusin", function () { paused = true; });
      viewport.addEventListener("focusout", function () { paused = false; });

      // Touch swipe support on mobile
      var touchStartX = 0;
      viewport.addEventListener("touchstart", function (e) {
        touchStartX = e.changedTouches[0].clientX;
      }, { passive: true });
      viewport.addEventListener("touchend", function (e) {
        var diff = e.changedTouches[0].clientX - touchStartX;
        if (Math.abs(diff) > 40) {
          goSlide(diff < 0 ? currentSlide + 1 : currentSlide - 1);
        }
      }, { passive: true });
    }

    if (!reducedMotion) {
      autoTimer = window.setInterval(function () {
        if (!paused) goSlide(currentSlide + 1);
      }, 4800);
    }

    window.addEventListener("resize", function () { goSlide(currentSlide); });
    window.addEventListener("beforeunload", function () {
      if (autoTimer) window.clearInterval(autoTimer);
    });
    goSlide(0);
  }

  // ------------------------------------------------------------------
  // 5. DISCREET FOOTER ADMINISTRATOR ACCESS MODAL
  // ------------------------------------------------------------------
  var adminModalEl = document.getElementById("adminAuthModal");
  var openAdminBtn = document.getElementById("open-admin-modal-btn");
  if (adminModalEl && openAdminBtn && typeof window.bootstrap !== "undefined") {
    var adminModal = new window.bootstrap.Modal(adminModalEl);
    openAdminBtn.addEventListener("click", function () {
      adminModal.show();
    });

    var adminTabs = document.querySelectorAll("[data-admin-modal-tab]");
    var loginPane = document.getElementById("admin-modal-login-pane");
    var regPane = document.getElementById("admin-modal-register-pane");
    adminTabs.forEach(function (tab) {
      tab.addEventListener("click", function () {
        var target = tab.dataset.adminModalTab;
        adminTabs.forEach(function (t) { t.classList.toggle("active", t === tab); });
        if (loginPane && regPane) {
          loginPane.classList.toggle("d-none", target !== "login");
          regPane.classList.toggle("d-none", target !== "register");
        }
      });
    });
  }
})();
