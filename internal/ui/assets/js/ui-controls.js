import { el, svgEl } from "./state.js";

const registry = new Map();

function closeAll(exceptWrap = null) {
  for (const entry of registry.values()) {
    if (entry.wrap !== exceptWrap) {
      entry.wrap.classList.remove("open", "up");
      entry.menu.classList.add("hidden");
      entry.trigger.setAttribute("aria-expanded", "false");
    }
  }
}

function makeChevron() {
  const svg = svgEl("svg", {
    class: "kl-select-chevron",
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": "2",
    "stroke-linecap": "round",
    "stroke-linejoin": "round"
  });
  svg.appendChild(svgEl("path", { d: "m6 9 6 6 6-6" }));
  return svg;
}

function makeCheck() {
  const svg = svgEl("svg", {
    class: "kl-select-check",
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": "2.2",
    "stroke-linecap": "round",
    "stroke-linejoin": "round"
  });
  svg.appendChild(svgEl("polyline", { points: "20 6 9 17 4 12" }));
  return svg;
}

function renderEntry(entry) {
  const { sel, wrap, trigger, valSpan, menu } = entry;
  const opts = Array.from(sel.options);
  const selected = opts.find((o) => o.value === sel.value) || opts[0] || null;

  trigger.disabled = sel.disabled || opts.length === 0;
  if (selected) {
    valSpan.textContent = selected.dataset.display || selected.textContent || selected.value;
    valSpan.classList.toggle("is-empty", opts.length === 0);
  } else {
    valSpan.textContent = "No scans available";
    valSpan.classList.add("is-empty");
  }

  menu.innerHTML = "";
  if (opts.length === 0) {
    const empty = el("div", "kl-select-opt-sub", "Empty");
    empty.style.padding = "6px 8px";
    menu.appendChild(empty);
    return;
  }

  opts.forEach((opt) => {
    const isSel = opt.value === sel.value;
    const item = el("button", `kl-select-opt${isSel ? " selected" : ""}`);
    item.type = "button";
    item.setAttribute("role", "option");
    item.setAttribute("aria-selected", String(isSel));

    if (opt.dataset.domain) {
      const stack = el("div", "kl-select-opt-stack");
      const top = el("div", "kl-select-opt-top");
      top.appendChild(el("span", "kl-select-opt-main", opt.dataset.domain));
      if (opt.dataset.score !== undefined) {
        top.appendChild(el("span", "mono kl-select-opt-sub", `${opt.dataset.score}/100`));
      }
      stack.appendChild(top);
      if (opt.dataset.scanid) {
        stack.appendChild(el("span", "kl-select-opt-sub mono", opt.dataset.scanid));
      }
      item.appendChild(stack);
    } else {
      item.appendChild(el("span", "kl-select-opt-main", opt.textContent));
    }

    if (isSel) {
      item.appendChild(makeCheck());
    }

    item.addEventListener("click", () => {
      const changed = sel.value !== opt.value;
      sel.value = opt.value;
      closeAll();
      renderEntry(entry);
      if (changed) {
        sel.dispatchEvent(new Event("change", { bubbles: true }));
      }
      trigger.focus();
    });
    menu.appendChild(item);
  });

  if (opts.some((o) => o.dataset.domain) && sel.id === "baselineSelect") {
    wrap.classList.add("align-right");
  }
}

export function syncSelectUI(target) {
  if (!target) {
    for (const entry of registry.values()) renderEntry(entry);
    return;
  }
  const sel = typeof target === "string" ? document.getElementById(target) : target;
  if (sel && registry.has(sel)) {
    renderEntry(registry.get(sel));
  }
}

export function enhanceSelects() {
  document.querySelectorAll("select").forEach((sel) => {
    if (registry.has(sel)) return;

    const wrap = el("div", "kl-select");
    if (sel.closest(".sidebar-scan") || sel.closest(".form-grid") || sel.closest(".edit-row")) {
      wrap.classList.add("kl-select-full");
    }

    const trigger = el("button", "kl-select-trigger");
    trigger.type = "button";
    trigger.setAttribute("aria-haspopup", "listbox");
    trigger.setAttribute("aria-expanded", "false");
    if (sel.getAttribute("aria-label")) {
      trigger.setAttribute("aria-label", sel.getAttribute("aria-label"));
    }

    const valSpan = el("span", "kl-select-val", "");
    trigger.append(valSpan, makeChevron());

    const menu = el("div", "kl-select-menu hidden");
    menu.setAttribute("role", "listbox");

    sel.parentNode.insertBefore(wrap, sel);
    wrap.append(sel, trigger, menu);
    sel.classList.add("sr-only");
    sel.tabIndex = -1;

    const entry = { sel, wrap, trigger, valSpan, menu };
    registry.set(sel, entry);

    trigger.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (trigger.disabled) return;
      const wasOpen = wrap.classList.contains("open");
      closeAll(wasOpen ? null : wrap);
      if (!wasOpen) {
        renderEntry(entry);
        const rect = trigger.getBoundingClientRect();
        const spaceBelow = window.innerHeight - rect.bottom;
        wrap.classList.toggle("up", spaceBelow < 220 && rect.top > 240);
        wrap.classList.add("open");
        menu.classList.remove("hidden");
        trigger.setAttribute("aria-expanded", "true");
      }
    });

    trigger.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        closeAll();
      } else if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
        ev.preventDefault();
        const opts = Array.from(sel.options);
        if (opts.length === 0) return;
        const idx = Math.max(0, opts.findIndex((o) => o.value === sel.value));
        const nextIdx = ev.key === "ArrowDown"
          ? Math.min(opts.length - 1, idx + 1)
          : Math.max(0, idx - 1);
        if (nextIdx !== idx) {
          sel.value = opts[nextIdx].value;
          renderEntry(entry);
          sel.dispatchEvent(new Event("change", { bubbles: true }));
        }
      }
    });

    const mo = new MutationObserver(() => renderEntry(entry));
    mo.observe(sel, { childList: true, subtree: true, attributes: true, attributeFilter: ["disabled"] });
    sel.addEventListener("change", () => renderEntry(entry));

    renderEntry(entry);
  });

  document.addEventListener("click", (ev) => {
    if (!ev.target.closest(".kl-select")) closeAll();
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") closeAll();
  });
}
