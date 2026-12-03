const byId = id => document.getElementById(id);
const form = byId("create");
const nameInput = form.elements.namedItem("name");

async function api(path, options) {
  const response = await fetch("/api/v1/projects" + path, options);
  if (!response.ok) throw new Error("Запрос не выполнен (HTTP " + response.status + ").");
  return response.json();
}

async function openProject(id) {
  const project = await api("/" + encodeURIComponent(id) + "/open", { method: "POST" });
  byId("title").textContent = project.name;
  byId("sources").replaceChildren(...project.sources.map(source => {
    const row = document.createElement("li");
    row.textContent = source.name + " · " + source.status;
    return row;
  }));
  byId("empty").hidden = project.sources.length > 0;
  byId("catalog").hidden = true;
  byId("project").hidden = false;
  byId("back").focus();
}

async function catalog() {
  const projects = await api("");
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
nameInput.oninput = () => nameInput.setCustomValidity("");
byId("back").onclick = () => perform(catalog);
perform(catalog);
