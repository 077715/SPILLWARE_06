/* SPILLWARE Motion Primitives — Inspired by React Bits patterns, powered by GSAP + ScrollTrigger.
   Works natively with Flask/Jinja2, respects prefers-reduced-motion, and never blocks core UI. */
(function () {
  "use strict";

  var reducedMotion =
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  if (typeof window.gsap !== "undefined" && typeof window.ScrollTrigger !== "undefined") {
    window.gsap.registerPlugin(window.ScrollTrigger);
  }

  // 1. SplitText / Staggered Editorial Text Reveal
  function initSplitText() {
    var els = document.querySelectorAll("[data-sw-split]");
    if (!els.length || reducedMotion || typeof window.gsap === "undefined") return;

    els.forEach(function (el) {
      if (el.dataset.swSplitDone) return;
      el.dataset.swSplitDone = "1";
      var raw = el.textContent.trim();
      if (!raw) return;
      var words = raw.split(/\s+/);
      el.textContent = "";
      words.forEach(function (word, idx) {
        var span = document.createElement("span");
        span.className = "sw-split-word";
        span.textContent = word;
        el.appendChild(span);
        if (idx < words.length - 1) {
          el.appendChild(document.createTextNode(" "));
        }
      });

      var wordSpans = el.querySelectorAll(".sw-split-word");
      var useScroll = el.hasAttribute("data-sw-scroll");
      var animConfig = {
        opacity: 0,
        y: 18,
        filter: "blur(6px)",
        duration: 0.55,
        stagger: 0.045,
        ease: "power3.out",
        clearProps: "transform,opacity,filter"
      };
      if (useScroll && typeof window.ScrollTrigger !== "undefined") {
        animConfig.scrollTrigger = { trigger: el, start: "top 86%", once: true };
      }
      window.gsap.from(wordSpans, animConfig);
    });
  }

  // 2. Spotlight Cursor Glow Surfaces (React Bits SpotlightCard pattern)
  function initSpotlightSurfaces() {
    var cards = document.querySelectorAll(".sw-spotlight");
    if (!cards.length) return;
    cards.forEach(function (card) {
      card.addEventListener("pointermove", function (e) {
        var rect = card.getBoundingClientRect();
        card.style.setProperty("--sw-mx", (e.clientX - rect.left) + "px");
        card.style.setProperty("--sw-my", (e.clientY - rect.top) + "px");
      });
    });
  }

  // 3. Scroll-Triggered Staggered Section Reveals
  function initScrollReveals() {
    if (reducedMotion || typeof window.gsap === "undefined") return;
    var groups = document.querySelectorAll("[data-sw-reveal-group]");
    groups.forEach(function (group) {
      var items = group.querySelectorAll("[data-sw-reveal-item]");
      if (!items.length) return;
      var cfg = {
        opacity: 0,
        y: 22,
        duration: 0.5,
        stagger: 0.08,
        ease: "power2.out",
        clearProps: "transform,opacity"
      };
      if (typeof window.ScrollTrigger !== "undefined") {
        cfg.scrollTrigger = { trigger: group, start: "top 84%", once: true };
      }
      window.gsap.from(items, cfg);
    });
  }

  // 4. Subtle Scroll Parallax Elements
  function initParallax() {
    if (reducedMotion || typeof window.gsap === "undefined" || typeof window.ScrollTrigger === "undefined") {
      return;
    }
    document.querySelectorAll("[data-sw-parallax]").forEach(function (el) {
      var shift = Number(el.getAttribute("data-sw-parallax") || 24);
      window.gsap.to(el, {
        y: shift,
        ease: "none",
        scrollTrigger: {
          trigger: el,
          start: "top bottom",
          end: "bottom top",
          scrub: 0.6
        }
      });
    });
  }

  // 5. Kinetic Hash Scramble Micro-Interaction on hover (restores exact hash!)
  function initHashScramble() {
    if (reducedMotion) return;
    var chars = "0123456789abcdef";
    document.querySelectorAll("[data-sw-scramble]").forEach(function (el) {
      var original = el.textContent;
      var timer = null;
      el.addEventListener("mouseenter", function () {
        if (timer) window.clearInterval(timer);
        var frame = 0;
        timer = window.setInterval(function () {
          frame += 1;
          var out = "";
          for (var i = 0; i < original.length; i++) {
            var ch = original[i];
            if (i < frame * 2 || !/[0-9a-f]/i.test(ch)) {
              out += ch;
            } else {
              out += chars[Math.floor(Math.random() * chars.length)];
            }
          }
          el.textContent = out;
          if (frame * 2 >= original.length) {
            window.clearInterval(timer);
            el.textContent = original;
          }
        }, 22);
      });
      el.addEventListener("mouseleave", function () {
        if (timer) window.clearInterval(timer);
        el.textContent = original;
      });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initSplitText();
    initSpotlightSurfaces();
    initScrollReveals();
    initParallax();
    initHashScramble();
  });
})();
