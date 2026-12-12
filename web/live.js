const byId = id => document.getElementById(id);
const form = byId("create");
const nameInput = form.elements.namedItem("name");

async function api(path, options) {
  const response = await fetch("/api/v1/projects" + path, options);
  if (!response.ok) throw new Error("Запрос не выполнен (HTTP " + response.status + ").");
  return response.json();
}

const importForm = byId("import-log");
let activeProject = null;
let refreshTimer;
let viewVersion = 0;

function renderSources(project) {
  byId("case-name").textContent = project.name;
  byId("case-count").textContent = "Источников: " + project.sources.length;
  const groups = [["mem","Дампы памяти","import-memory"],["log","Журналы событий","import-log"],["disk","Образы дисков","import-disk"]];
  const sections = groups.map(([type, label, formId]) => {
    const sources = project.sources.filter(source => source.type === type);
    const button = control(label, "it", () => perform(async () => {
      const source = sources.find(source => source.status === "done");
      if (source) return selectSource(source);
      leaveDisk();
      byId(formId).elements.file.focus();
    }));
    button.append(element("em", "", String(sources.length)));
    return button;
  });
  if (project.sources.some(source => source.type === "log" && source.status === "done")) {
    sections.push(control("Хронология", "it", () => perform(async () => {
      leaveDisk();
      await showEvents(null, 0, "");
    })));
  }
  sections.push(control("Сравнение", "it compare-nav", () => perform(() => openComparison(project))));
  sections.push(control("Находки и отчёт", "it find-nav", () => perform(openFindings)));
  sections.push(control("Memo Assistant", "it memo-nav", () => perform(() => openMemo(project))));
  byId("sections").replaceChildren(...sections);
  byId("case-sources").replaceChildren(...project.sources.map(source =>
    control(source.name, "it", () => perform(() => selectSource(source)))));
  byId("sources").replaceChildren(...project.sources.map(source => {
    const row = document.createElement("li");
    const title = document.createElement("strong");
    title.textContent = source.name;
    const status = document.createElement("span");
    if (source.status === "parsing" && !source.sha256) {
      status.textContent = "Проверка SHA-256";
      const bar = document.createElement("progress");
      bar.max = 35;
      bar.value = source.progress;
      bar.setAttribute("aria-label", "Вычисление SHA-256");
      status.append(" ", bar);
    } else {
      const labels = { queued: "В очереди", parsing: "Разбор записей", done: "Разбор завершён" };
      status.textContent = source.status === "error" ? "Ошибка: " + source.error : labels[source.status];
    }
    if (source.status === "done" || (source.status === "parsing" && source.sha256)) {
      const units = { disk: "Объектов", mem: "Модулей", log: "Записей" };
      status.append(" · " + units[source.type] + ": " + source.records);
    }
    row.append(title, status);
    if (source.sha256) {
      const hash = document.createElement("code");
      hash.textContent = "SHA-256: " + source.sha256;
      row.append(hash);
    }
    if (source.status === "done" && ["log", "disk", "mem"].includes(source.type)) {
      const browse = document.createElement("button");
      const captions = { disk: "Открыть файлы", mem: "Открыть модули", log: "Открыть события" };
      browse.textContent = captions[source.type];
      browse.onclick = () => perform(() => selectSource(source));
      row.append(browse);
    }
    return row;
  }));
  byId("timeline").hidden = !project.sources.some(s => s.type === "log" && s.status === "done");
  byId("empty").hidden = project.sources.length > 0;
  clearTimeout(refreshTimer);
  if (project.sources.some(source => ["queued", "parsing"].includes(source.status))) {
    refreshTimer = setTimeout(() => refreshSources(project.id, viewVersion), 500);
  }
}

const pageSize = 50;
const filterForm = byId("filter-events");

async function showObjects(source, offset) {
  const path = "/" + encodeURIComponent(activeProject) + "/sources/" + encodeURIComponent(source.id);
  const memory = source.type === "mem";
  const endpoint = memory ? "/modules?" : "/files?";
  const page = await api(path + endpoint + new URLSearchParams({ offset, limit: pageSize }));
  const columns = memory ? ["Модуль", "Базовый адрес", "Размер, байт"] :
    ["Путь", "Тип", "Размер, байт", "SHA-256 файла", "События Sysmon", "Время NTFS (UTC)"];
  byId("object-columns").replaceChildren(...columns.map(label => {
    const th = document.createElement("th");
    th.textContent = label;
    return th;
  }));
  byId("file-rows").replaceChildren(...page.items.map(file => {
    const row = document.createElement("tr");
    const directory = file.type === "directory";
    const values = memory ? [file.path, file.base, file.size] :
      [file.path, directory ? "Каталог" : "Файл", directory ? "—" : file.size, file.sha256 ?? "—"];
    for (const value of values) row.insertCell().textContent = value;
    if (memory) return row;
    const actions = row.insertCell();
    if (!directory && file.sha256) {
      const button = document.createElement("button");
      button.textContent = "Найти запуски по SHA-256";
      button.onclick = () => perform(() => showEvents(source, 0, "", file));
      actions.append(button);
    }
    const times = row.insertCell();
    if (file.times.length) {
      const details = document.createElement("details");
      const summary = document.createElement("summary");
      summary.textContent = "Метки времени";
      details.append(summary);
      const labels = { created: "Создание", modified: "Изменение содержимого",
        metadata_changed: "Изменение записи", accessed: "Доступ" };
      for (const group of file.times) {
        const title = document.createElement("strong");
        title.textContent = group.attribute + " №" + group.attribute_id;
        const list = document.createElement("dl");
        for (const [key, label] of Object.entries(labels)) {
          if (!group[key]) continue;
          const term = document.createElement("dt");
          term.textContent = label;
          const value = document.createElement("dd");
          value.textContent = group[key];
          list.append(term, value);
        }
        details.append(title, list);
      }
      times.append(details);
    } else {
      times.textContent = "—";
    }
    return row;
  }));
  byId("disk-title").textContent = (memory ? "Модули · " : "Файлы · ") + source.name;
  byId("file-count").textContent = page.items.length ? "Объекты " + (offset + 1) + "–" + (offset + page.items.length) : "Объектов нет.";
  byId("prev-files").disabled = offset === 0;
  byId("next-files").disabled = page.next_offset === null;
  byId("prev-files").onclick = () => perform(() => showObjects(source, Math.max(0, offset - pageSize)));
  byId("next-files").onclick = () => perform(() => showObjects(source, page.next_offset));
  byId("record-detail").hidden = true;
  byId("events").hidden = true;
  byId("disk-files").hidden = false;
  byId("disk-title").focus();
}

async function showEvents(source, offset, eid, file = null) {
  const projectPath = "/" + encodeURIComponent(activeProject);
  const sourcePath = id => projectPath + "/sources/" + encodeURIComponent(id) + "/events";
  let path = source ? sourcePath(source.id) : projectPath + "/timeline";
  if (file) path = projectPath + "/sources/" + encodeURIComponent(source.id) + "/files/" + encodeURIComponent(file.id) + "/starts";
  const showSource = !source || Boolean(file);
  const params = new URLSearchParams({ offset, limit: pageSize });
  if (eid !== "") params.set("eid", eid);
  const page = await api(path + "?" + params);
  byId("record-detail").hidden = true;
  filterForm.elements.eid.value = eid;
  filterForm.hidden = Boolean(file);
  const download = byId("export-timeline");
  download.hidden = Boolean(source);
  if (!source) {
    const filter = eid === "" ? "" : "?" + new URLSearchParams({ eid });
    download.href = "/api/v1/projects" + projectPath + "/timeline/export" + filter;
  }
  byId("events-title").textContent = file ? "Запуски с тем же SHA-256 · " + file.path : source ? "События · " + source.name : "Хронология проекта";
  byId("event-source-heading").hidden = !showSource;
  byId("event-rows").replaceChildren(...page.items.map(record => {
    const row = document.createElement("tr");
    for (const value of [record.time, record.eid, record.host, record.provider]) {
      row.insertCell().textContent = value ?? "—";
    }
    if (showSource) row.insertCell().textContent = record.source_name;
    const button = document.createElement("button");
    button.textContent = "Открыть запись";
    button.onclick = () => perform(() => openRecord(record));
    row.insertCell().append(button);
    return row;
  }));
  byId("event-count").textContent = page.items.length
    ? "Записи " + (offset + 1) + "–" + (offset + page.items.length)
    : (file ? "Запусков с таким SHA-256 в журналах проекта нет." : source ? "События не найдены." : "События с указанным временем не найдены.");
  byId("prev-events").disabled = offset === 0;
  byId("next-events").disabled = page.next_offset === null;
  byId("prev-events").onclick = () => perform(() => showEvents(source, Math.max(0, offset - pageSize), eid, file));
  byId("next-events").onclick = () => perform(() => showEvents(source, page.next_offset, eid, file));
  filterForm.onsubmit = event => {
    event.preventDefault();
    perform(() => showEvents(source, 0, filterForm.elements.eid.value));
  };
  byId("disk-files").hidden = true;
  byId("events").hidden = false;
  byId("events-title").focus();
}

async function openFindings() {
  await pendingNotes;
  const items = await api("/" + encodeURIComponent(activeProject) + "/findings");
  leaveDisk();
  byId("project").classList.add("find-active");
  byId("crumbs").textContent = byId("case-name").textContent + " › Находки и отчёт";
  renderFindings(items);
  byId("find-title").focus();
}

let pendingNotes = Promise.resolve();

function findingTitle(item) {
  return item.second ? "Связь записей" : "Event ID " + (item.eid ?? "—");
}

function findingSource(item) {
  return item.t === "evt" ? eventTitle(item) :
    [item.source_name, item.name, item.object_id].join(" · ");
}

function findingSources(item) {
  return item.second ? findingSource(item) + " ↔ " + findingSource(item.second) : findingSource(item);
}

function renderFindings(items) {
  const projectPath = "/" + encodeURIComponent(activeProject);
  const storageKey = "memowire.findings.excluded." + activeProject;
  const excluded = new Set(JSON.parse(localStorage.getItem(storageKey) || "[]"));
  const empty = items.length === 0;
  byId("find-count").textContent = "Сохранено: " + items.length + " · в отчёт попадут отмеченные";
  byId("find-empty").hidden = !empty;
  byId("finding-list").hidden = byId("find-export").hidden = byId("findings-report").hidden = empty;
  const fullReport = byId("findings-report");
  fullReport.onclick = async event => {
    event.preventDefault();
    const href = fullReport.href;
    await pendingNotes;
    const link = document.createElement("a");
    link.href = href;
    link.download = "";
    link.click();
  };
  const exportButton = byId("find-export");
  const selected = () => items.filter(item => !excluded.has(item.id));
  exportButton.disabled = !selected().length;
  exportButton.onclick = () => perform(async () => {
    await pendingNotes;
    const lines = ["# Отчёт MemoWire", "", "    " + byId("case-name").textContent.replaceAll("\n", "\n    "), ""];
    for (const item of selected()) {
      lines.push("## " + findingTitle(item), "");
      // Indented evidence remains literal Markdown, including analyst-entered text.
      for (const value of [findingSources(item), item.note]) {
        for (const line of (value || "—").split(/\r?\n/)) lines.push("    " + line);
        lines.push("");
      }
    }
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([lines.join("\n")], {type:"text/markdown;charset=utf-8"}));
    link.download = "memowire-report.md";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  });
  byId("finding-list").replaceChildren(...items.map(item => {
    const row = element("div", "finding-row", "");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = !excluded.has(item.id);
    box.setAttribute("aria-label", "Включить в отчёт · " + findingSources(item));
    box.onchange = () => {
      if (box.checked) excluded.delete(item.id);
      else excluded.add(item.id);
      localStorage.setItem(storageKey, JSON.stringify([...excluded]));
      exportButton.disabled = !selected().length;
    };
    const info = element("div", "finding-info", "");
    const note = element("textarea", "ta", "");
    note.maxLength = 16000;
    note.placeholder = "Комментарий аналитика…";
    note.setAttribute("aria-label", "Комментарий аналитика");
    note.value = item.note;
    note.onchange = () => {
      const value = note.value;
      pendingNotes = pendingNotes.then(async () => {
        const saved = await api(projectPath + "/findings/" + encodeURIComponent(item.id), {
          method:"PATCH", headers:{"Content-Type":"application/json"},
          body:JSON.stringify({note:value})
        });
        item.note = saved.note;
      }).catch(error => {
        byId("error").textContent = "Комментарий не сохранён. " + error.message;
        note.value = item.note;
      });
    };
    info.append(element("b", "", findingTitle(item)), element("div", "mo", findingSources(item)), note);
    const actions = element("div", "finding-actions", "");
    const members = item.second ? [item, item.second] : [item];
    members.forEach((member, index) => {
      actions.append(control(index ? "Ко второй записи" : "К источнику", "btn", () => perform(async () => {
        await pendingNotes;
        if (item.second) {
          await openComparisonRecord(activeProject, member.source_id, member.object_id, findingSource(member));
        } else {
          leaveDisk();
          await openRecord({...item, id:item.object_id});
        }
      })));
    });
    actions.append(control("Удалить", "btn", () => perform(async () => {
      if (!window.confirm("Удалить находку и её заметку?")) return;
      await pendingNotes;
      await api(projectPath + "/findings/" + encodeURIComponent(item.id), {method:"DELETE"});
      await openFindings();
    })));
    row.append(box, info, actions);
    return row;
  }));
}

function eventTitle(record) {
  return [record.source_name, "Event ID " + (record.eid ?? "—"), record.host, record.time,
          record.object_id ?? record.id].filter(Boolean).join(" · ");
}

async function openRecord(record) {
  const projectPath = "/" + encodeURIComponent(activeProject);
  const sourcePath = id => projectPath + "/sources/" + encodeURIComponent(id) + "/events";
  const data = await api(sourcePath(record.source_id) + "/" + encodeURIComponent(record.id) + "/raw");
  renderProcessStarts(data.process_starts, sourcePath);
  byId("record-title").textContent = eventTitle(record);
  byId("raw-event").textContent = data.raw;
  const form = byId("save-finding");
  form.elements.note.value = data.note ?? "";
  byId("finding-status").textContent = "";
  form.onsubmit = event => {
    event.preventDefault();
    perform(async () => {
      await api(projectPath + "/sources/" + encodeURIComponent(record.source_id) + "/findings", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ object_id: record.id, note: form.elements.note.value })
      });
      byId("finding-status").textContent = "Находка сохранена.";
    });
  };
  byId("record-detail").hidden = false;
  byId("record-title").focus();
}

function renderProcessStarts(starts, sourcePath) {
  const panel = byId("process-starts");
  const raw = byId("process-raw");
  raw.hidden = true;
  raw.textContent = "";
  panel.hidden = starts.length === 0;
  panel.querySelector("ul").replaceChildren(...starts.map(start => {
    const item = document.createElement("li");
    const link = document.createElement("button");
    link.textContent = [start.name, "PID " + start.pid, start.source_name, start.time].filter(Boolean).join(" · ");
    link.onclick = () => perform(async () => {
      const record = await api(sourcePath(start.source_id) + "/" + encodeURIComponent(start.id) + "/raw");
      raw.textContent = record.raw;
      raw.hidden = false;
    });
    item.append(link);
    return item;
  }));
}

async function refreshSources(id, version) {
  try {
    const project = await api("/" + encodeURIComponent(id));
    if (version !== viewVersion || id !== activeProject) return;
    byId("import-status").textContent = "";
    renderSources(project);
  } catch (error) {
    if (version !== viewVersion || id !== activeProject) return;
    byId("import-status").textContent = "Не удалось обновить состояние. Повтор через 2 секунды.";
    refreshTimer = setTimeout(() => refreshSources(id, version), 2000);
  }
}

async function openProject(id) {
  const path = "/" + encodeURIComponent(id);
  const project = await api(path + "/open", { method: "POST" });
  byId("record-detail").hidden = true;
  byId("events").hidden = true;
  byId("disk-files").hidden = true;
  byId("import-disk").reset();
  byId("import-memory").reset();
  activeProject = id;
  leaveDisk();
  byId("findings-report").href = "/api/v1/projects" + path + "/findings/report.docx";
  viewVersion++;
  importForm.reset();
  byId("import-status").textContent = "";
  byId("title").textContent = project.name;
  renderSources(project);
  byId("catalog").hidden = true;
  byId("project").hidden = false;
  byId("back").focus();
}

async function catalog() {
  const projects = await api("");
  activeProject = null;
  leaveDisk();
  byId("case-name").textContent = "Проекты";
  byId("case-count").textContent = "";
  byId("case-sources").replaceChildren();
  byId("sections").replaceChildren();
  viewVersion++;
  clearTimeout(refreshTimer);
  const cards = projects.map(project => {
    const card = byId("card").content.firstElementChild.cloneNode(true);
    card.querySelector("b").textContent = project.name;
    card.querySelector("small").textContent = "Источники: " + project.sources.length;
    card.onclick = () => perform(() => openProject(project.id));
    return card;
  });
  byId("cards").replaceChildren(...cards);
  byId("project").hidden = true;
  byId("catalog").hidden = false;
}

let busy = false;
async function perform(action) {
  if (busy) return;
  busy = true;
  byId("error").textContent = "";
  try {
    await action();
  } catch (error) {
    byId("error").textContent = error.message;
  } finally {
    busy = false;
  }
}

form.onsubmit = event => {
  event.preventDefault();
  const name = nameInput.value.trim();
  if (!name) {
    nameInput.setCustomValidity("Введите название проекта.");
    nameInput.reportValidity();
    return;
  }
  perform(async () => {
    const project = await api("", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name })
    });
    form.reset();
    await catalog();
    await openProject(project.id);
  });
};
function uploadSource(event) {
  const uploadForm = event.currentTarget;
  event.preventDefault();
  perform(async () => {
    const id = activeProject;
    const version = ++viewVersion;
    clearTimeout(refreshTimer);
    byId("import-status").textContent = "Копирование файла…";
    try {
      await api("/" + encodeURIComponent(id) + "/sources", {
        method: "POST", body: new FormData(uploadForm)
      });
      uploadForm.reset();
    } finally {
      await refreshSources(id, version);
    }
  });
}
importForm.onsubmit = uploadSource;
byId("import-disk").onsubmit = uploadSource;
byId("import-memory").onsubmit = uploadSource;
byId("timeline").onclick = () => perform(() => showEvents(null, 0, ""));
nameInput.oninput = () => nameInput.setCustomValidity("");
byId("back").onclick = () => perform(catalog);
byId("home").onclick = () => perform(catalog);
function overview() {
  perform(() => activeProject ? openProject(activeProject) : catalog());
}
byId("side-home").onclick = byId("overview").onclick = overview;
byId("close-meta").onclick = () => { byId("mt").hidden = true; };
byId("toggle-pane").onclick = () => byId("app").classList.toggle("nopn");
if (innerWidth <= 640) byId("app").classList.add("nopn");
byId("query").oninput = event => {
  const {source, directory} = diskView;
  if (source) browseDisk(source,directory,0,event.target.value).catch(error => {
    byId("error").textContent = error.message;
  });
};
byId("search-disk").onclick = () => byId("query").focus();
document.addEventListener("keydown", event => {
  if (diskView.source && (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "f") {
    event.preventDefault();
    byId("query").focus();
  }
});
byId("add-image").onclick = () => byId("import-disk").elements.file.click();
byId("import-disk").elements.file.onchange = event => {
  if (diskView.source && event.target.files.length) {
    leaveDisk();
    byId("import-disk").requestSubmit();
  }
};
async function boot() {
  byId("retry").hidden = true;
  try {
    await catalog();
    byId("splash").hidden = true;
  } catch (error) {
    byId("sl").textContent = error.message;
    byId("retry").hidden = false;
  }
}
byId("retry").onclick = boot;
boot();
const grip = byId("rz");
grip.onpointerdown = event => grip.setPointerCapture(event.pointerId);
grip.onpointermove = event => {
  if (!grip.hasPointerCapture(event.pointerId)) return;
  byId("mt").style.width = Math.min(innerWidth * 0.55, Math.max(230, innerWidth - event.clientX - 10)) + "px";
};
