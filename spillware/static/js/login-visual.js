/* Lightweight interactive Three.js evidence lattice on SPILLWARE auth screens. */
(function () {
  "use strict";

  var canvas = document.getElementById("login-three-canvas");
  if (!canvas || typeof window.THREE === "undefined") return;
  if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

  var renderer;
  try {
    renderer = new window.THREE.WebGLRenderer({ canvas: canvas, alpha: true, antialias: true });
  } catch (_e) {
    return;
  }

  var scene = new window.THREE.Scene();
  var camera = new window.THREE.PerspectiveCamera(48, 1, 0.1, 100);
  camera.position.z = 11;

  function resize() {
    var parent = canvas.parentElement;
    if (!parent) return;
    var w = parent.clientWidth || 600;
    var h = parent.clientHeight || 600;
    renderer.setSize(w, h, false);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
  }
  resize();

  var group = new window.THREE.Group();
  scene.add(group);

  var nodeGeom = new window.THREE.SphereGeometry(0.11, 12, 12);
  var limeMat = new window.THREE.MeshBasicMaterial({ color: 0xdb2777 });
  var orangeMat = new window.THREE.MeshBasicMaterial({ color: 0x0284c7 });
  var points = [];

  for (var i = 0; i < 24; i++) {
    var angle = (i / 24) * Math.PI * 2;
    var radius = 2.8 + (i % 3) * 0.9;
    var vec = new window.THREE.Vector3(
      Math.cos(angle) * radius,
      Math.sin(angle * 1.5) * 2.3,
      Math.sin(angle) * radius * 0.55
    );
    points.push(vec);
    var mesh = new window.THREE.Mesh(nodeGeom, i % 5 === 0 ? orangeMat : limeMat);
    mesh.position.copy(vec);
    group.add(mesh);
  }

  var linePositions = [];
  for (var a = 0; a < points.length; a++) {
    for (var b = a + 1; b < points.length; b++) {
      if (points[a].distanceTo(points[b]) < 2.6) {
        linePositions.push(points[a].x, points[a].y, points[a].z, points[b].x, points[b].y, points[b].z);
      }
    }
  }
  var lineGeom = new window.THREE.BufferGeometry();
  lineGeom.setAttribute("position", new window.THREE.Float32BufferAttribute(linePositions, 3));
  var lineMat = new window.THREE.LineBasicMaterial({ color: 0xf472b6, transparent: true, opacity: 0.45 });
  group.add(new window.THREE.LineSegments(lineGeom, lineMat));

  var rafId = 0;
  function animate() {
    rafId = window.requestAnimationFrame(animate);
    group.rotation.y += 0.0016;
    group.rotation.x += 0.0006;
    renderer.render(scene, camera);
  }
  animate();

  window.addEventListener("resize", resize);
  window.addEventListener("beforeunload", function () {
    window.cancelAnimationFrame(rafId);
    window.removeEventListener("resize", resize);
    renderer.dispose();
  });
})();
