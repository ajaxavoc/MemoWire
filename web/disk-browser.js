const diskView = { source: null, directory: "", revision: 0, history: [], position: -1 };
function element(tag, className, text) {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = text;
  return node;
}
function control(label, className, action) {
  const button = element("button", className, label);
  button.onclick = action;
  return button;
}
function leaveDisk() {
  diskView.revision++;
  diskView.source = null;
  diskView.history = [];
  diskView.position = -1;
  byId("project").classList.remove("disk-active", "find-active", "compare-active", "memo-active");
  for (const id of ["mt", "search-wrap", "up", "disk-forward", "disk-files"]) byId(id).hidden = true;
  byId("crumbs").textContent = activeProject ? byId("case-name").textContent : "Проекты";
}
function selectSource(source) {
  if (source.status !== "done") {
    leaveDisk();
    byId("sources").scrollIntoView();
    return;
  }
  if (source.type === "disk") return browseDisk(source, "");
  leaveDisk();
  return source.type === "log" ? showEvents(source, 0, "") : showObjects(source, 0);
}
function fileDetails(file, row, source) {
  document.querySelectorAll("#file-rows .sel").forEach(node => node.classList.remove("sel"));
  row.classList.add("sel");
  const panel = byId("mb");
  panel.replaceChildren(element("h3", "", file.path.split("\\").pop()));
  function field(label, value) {
    if (value == null) return;
    const block = element("div", "f", "");
    block.append(element("label", "", label), element("div", "", String(value)));
    panel.append(block);
  }
  field("Полный путь", file.path);
  field("Источник", source.name);
  field("Размер, байт", file.size);
  field("SHA-256", file.sha256);
  for (const group of file.times) {
    for (const [key, label] of Object.entries({created:"Создан", modified:"Изменён", accessed:"Открыт", metadata_changed:"Метаданные изменены"})) {
      field(group.attribute + " · " + label, group[key]);
    }
  }
  byId("ma").replaceChildren();
  if (file.sha256) byId("ma").append(control("К событиям Sysmon", "btn pr", () => perform(async () => {
    await showEvents(source, 0, "", file);
    leaveDisk();
  })));
  byId("mt").hidden = false;
}
async function browseDisk(source, directory, offset = 0, query = "", historyIndex = null) {
  byId("project").classList.remove("find-active", "compare-active", "memo-active");
  const revision = ++diskView.revision;
  const params = new URLSearchParams({offset, limit: pageSize, search: query});
  if (!query) params.set("directory", directory);
  const page = await api("/" + encodeURIComponent(activeProject) + "/sources/" + encodeURIComponent(source.id) + "/files?" + params);
  if (revision !== diskView.revision) return;
  if (source.id !== diskView.source?.id) {
    diskView.history = [];
    diskView.position = -1;
  }
  if (historyIndex !== null) diskView.position = historyIndex;
  else if (directory !== diskView.history[diskView.position]) {
    diskView.history.splice(diskView.position + 1, Infinity, directory);
    diskView.position++;
  }
  Object.assign(diskView, {source, directory});
  byId("query").value = query;
  byId("project").classList.add("disk-active");
  for (const id of ["disk-files","search-wrap"]) byId(id).hidden = false;
  byId("mt").hidden = true;
  byId("disk-title").replaceChildren(document.createTextNode(source.name), element("span","sub","Образ диска · Готово"));
  const visit = path => perform(() => browseDisk(source, path));
  const parts = directory ? directory.split("\\") : [];
  byId("crumbs").replaceChildren(control(source.name,"",() => visit("")));
  parts.forEach((part,i) => byId("crumbs").append(" › ",control(part,"",() => visit(parts.slice(0,i+1).join("\\")))));
  for (const [id, delta] of [["up", -1], ["disk-forward", 1]]) {
    const target = diskView.position + delta;
    byId(id).hidden = false;
    byId(id).disabled = target < 0 || target >= diskView.history.length;
    byId(id).onclick = () => perform(() => browseDisk(source, diskView.history[target], 0, "", target));
  }
  const folder = path => control("▰  " + path.split("\\").pop(),"fd",() => visit(path));
  byId("folders").replaceChildren(...page.volumes.map(folder), ...page.items.filter(f => f.type === "directory").map(f => folder(f.path)));
  byId("object-columns").replaceChildren(...["Имя","Тип","Размер","Изменён","Статус"].map(s => element("th","",s)));
  const rows = page.items.map(file => {
    const row = document.createElement("tr");
    const name = file.path.split("\\").pop();
    const dir = file.type === "directory";
    const label = control("", "nm", () => dir ? visit(file.path) : fileDetails(file,row,source));
    label.append(element("span","ft",dir ? "DIR" : (name.includes(".") ? name.split(".").pop().slice(0,5).toUpperCase() : "FILE")),element("b","",name));
    row.insertCell().append(label);
    for (const val of [dir ? "Каталог" : "Файл",dir ? "—" : file.size.toLocaleString("ru-RU")+" Б",file.times.find(t => t.modified)?.modified ?? "—"]) row.insertCell().textContent = val;
    row.insertCell().append(element("span","stt ok","Готово"));
    row.onclick = () => fileDetails(file,row,source);
    return row;
  });
  byId("file-rows").replaceChildren(...rows);
  if (rows.length) fileDetails(page.items[0],rows[0],source);
  byId("file-count").textContent = rows.length ? (offset+1)+"–"+(offset+rows.length) : page.volumes.length ? "" : "Ничего не найдено";
  byId("prev-files").disabled = offset === 0;
  byId("next-files").disabled = page.next_offset == null;
  byId("prev-files").onclick = () => perform(() => browseDisk(source,directory,Math.max(0,offset-pageSize),query));
  byId("next-files").onclick = () => perform(() => browseDisk(source,directory,page.next_offset,query));
}
