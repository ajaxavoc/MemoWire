const compareTime = new Intl.DateTimeFormat("ru-RU", {
  timeZone: "Etc/GMT-5", dateStyle: "short", timeStyle: "medium"
});

// The API supplies UTC ISO times with up to seven fractional digits (NTFS).
function compareTicks(time) {
  const parts = /^(.*T\d{2}:\d{2}:\d{2})(?:\.(\d{1,7}))?(Z|[+-]\d{2}:\d{2})$/.exec(time);
  if (!parts) return null;
  const millis = Date.parse(parts[1] + parts[3]);
  if (!Number.isFinite(millis)) return null;
  return BigInt(millis) * 10000n + BigInt((parts[2] || "").padEnd(7, "0"));
}

async function openComparisonRecord(projectId, sourceId, objectId, label) {
  const path = "/" + encodeURIComponent(projectId) + "/sources/" + encodeURIComponent(sourceId);
  const entry = await api(path + "/compare/" + encodeURIComponent(objectId));
  const dialog = byId("compare-detail");
  dialog.querySelector("h2").textContent = label;
  dialog.querySelector("pre").textContent = entry.data.t === "evt" ? entry.raw :
    JSON.stringify({metadata:entry.data, origin:JSON.parse(entry.raw)}, null, 2);
  dialog.showModal();
}

async function openComparison(project) {
  leaveDisk();
  byId("project").classList.add("compare-active");
  byId("crumbs").textContent = project.name + " › Сравнение";
  byId("compare-title").focus();
  const sources = project.sources.filter(source => source.status === "done");
  const selected = [null, null];
  const endpoint = sid => "/" + encodeURIComponent(project.id) + "/sources/" + encodeURIComponent(sid) + "/compare";
  const formatTime = value => value ? compareTime.format(new Date(value)) : null;
  const basename = path => path?.split(/[\\/]/).pop();
  const equalText = (a, b) => a && b ? a.toLowerCase() === b.toLowerCase() : null;

  const save = byId("save-pair");
  save.onclick = () => perform(async () => {
    const [left, right] = selected;
    await api("/" + encodeURIComponent(project.id) + "/findings/pair", {
      method:"POST", headers:{"Content-Type":"application/json"},
      body:JSON.stringify({left_id:left.id, right_id:right.id})
    });
    if (selected[0] === left && selected[1] === right) {
      byId("pair-status").textContent = "Связь сохранена.";
    }
  });

  function compare() {
    const [a, b] = selected;
    const x = basename(a?.path), y = basename(b?.path);
    const first = compareTicks(a?.time), second = compareTicks(b?.time);
    const delta = first === null || second === null ? null :
      Number(first >= second ? first - second : second - first) / 10000000;
    const fields = [
      ["Хост", a?.host, b?.host, equalText(a?.host, b?.host)],
      ["Имя файла", x, y, equalText(x, y)],
      ["Время (UTC+5)", formatTime(a?.time), formatTime(b?.time), delta === null ? null : delta <= 60]
    ];
    const comparable = fields.filter(field => typeof field[3] === "boolean");
    const same = a && b && a.id === b.id;
    save.disabled = !a || !b || same;
    byId("pair-status").textContent = "";
    byId("compare-score").textContent = same ? "Выбрана одна и та же запись" :
      "Совпадений: " + comparable.filter(field => field[3]).length + " · сопоставимых полей: " + comparable.length + " из 3";
    byId("compare-rows").replaceChildren(...fields.map(([label,left,right,match], index) => {
      const row = document.createElement("tr");
      for (const value of [label,left,right]) row.insertCell().textContent = value || "—";
      const status = typeof match !== "boolean" ? "Нет данных" : index === 2 ?
        (match ? "Близко · Δ " : "Δ ") + delta + " с" : match ? "Совпадает" : "Не совпадает";
      row.insertCell().append(element("span", "stt " + (match ? "ok" : "rv"), status));
      return row;
    }));
  }

  const panes = byId("compare-panes");
  panes.replaceChildren();
  compare();
  async function buildPane(side) {
    const pane = element("div", "compare-pane", "");
    panes.append(pane);
    const source = document.createElement("select");
    const record = document.createElement("select");
    const sideName = side ? "справа" : "слева";
    source.setAttribute("aria-label", "Источник " + sideName);
    record.setAttribute("aria-label", "Запись " + sideName);
    for (const s of sources) source.add(new Option(s.name, s.id));
    if (sources.length) source.selectedIndex = Math.min(side, sources.length - 1);
    const detail = element("div", "", "");
    const picker = element("div", "compare-picker", "");
    const pages = element("div", "compare-pages", "");
    picker.append(record, pages);
    pane.append(source, picker, detail);
    let revision = 0;
    async function load(offset) {
      const current = ++revision;
      const sid = source.value;
      record.replaceChildren();
      detail.replaceChildren();
      pages.replaceChildren();
      selected[side] = null;
      compare();
      if (!sid) {
        detail.textContent = "Добавьте источник и дождитесь завершения разбора.";
        return;
      }
      detail.textContent = "Загрузка записей…";
      let result;
      try {
        result = await api(endpoint(sid) + "?offset=" + offset);
      } catch (error) {
        if (revision === current && pane.isConnected) detail.textContent = error.message;
        return;
      }
      if (revision !== current || !pane.isConnected) return;
      for (const r of result.items) record.add(new Option([r.label,r.path || r.time || r.id].join(" · "), r.id));
      function display() {
        detail.replaceChildren();
        const r = result.items[record.selectedIndex];
        selected[side] = r;
        compare();
        if (!r) {
          detail.textContent = "В источнике нет записей для сравнения.";
          return;
        }
        for (const [label,value] of [["Источник",source.selectedOptions[0].text],["Хост",r.host],
          ["Путь",r.path],[r.time_label + " (UTC+5)",formatTime(r.time)]]) {
          const field = element("div", "f", "");
          const caption = element("label", "", label);
          if (label === "Путь" && value) {
            const copy = control("Копировать", "cpb", () => perform(async () => {
              await navigator.clipboard.writeText(value);
              copy.textContent = "Скопировано";
            }));
            copy.setAttribute("aria-label", "Копировать путь " + sideName);
            caption.append(copy);
          }
          field.append(caption, element("div","",value || "—"));
          detail.append(field);
        }
        detail.append(control("Открыть запись", "btn", () => perform(() =>
          openComparisonRecord(project.id, sid, r.id, r.label))));
      }
      record.onchange = display;
      display();
      if (offset) pages.append(control("Назад","btn",() => perform(() => load(offset - 50))));
      if (result.next_offset !== null) pages.append(control("Далее","btn",() => perform(() => load(result.next_offset))));
    }
    source.onchange = () => load(0);
    await load(0);
  }
  await Promise.all([buildPane(0), buildPane(1)]);
}
