async function openMemo(project) {
  const base = "/" + encodeURIComponent(project.id) + "/chats";
  const form = byId("memo-compose");
  const question = form.elements.question;
  const context = form.elements.source;
  leaveDisk();
  byId("project").classList.add("memo-active");
  byId("crumbs").textContent = project.name + " › Memo Assistant";
  context.replaceChildren(new Option("Всё расследование", ""));
  for (const source of project.sources) context.add(new Option(source.name, source.id));
  let current = null;
  const drafts = new Map();
  question.value = "";

  async function refresh(id) {
    const chats = await api(base);
    const chat = chats.find(c => c.id === id) || chats[0];
    const messages = chat ? await api(base + "/" + encodeURIComponent(chat.id)) : [];
    current = chat?.id ?? null;
    question.value = drafts.get(current) || "";
    byId("chat-list").replaceChildren(...chats.map(c => {
      const row = element("div", "memo-thread" + (c.id === current ? " active" : ""), "");
      const select = control(c.title, "", () => perform(() => refresh(c.id)));
      const remove = control("×", "nv", () => perform(async () => {
        if (!window.confirm("Удалить чат и его сообщения?")) return;
        await api(base + "/" + encodeURIComponent(c.id), {method:"DELETE"});
        drafts.delete(c.id);
        await refresh(current);
      }));
      remove.setAttribute("aria-label", "Удалить чат " + c.title);
      row.append(select, remove);
      return row;
    }));
    const history = byId("chat-history");
    history.replaceChildren(...messages.map(message => {
      if (message.role === "user") return element("div", "um", message.text);
      const row = element("div", "msgrow", "");
      const face = document.querySelector(".memo-header .aio").cloneNode(true);
      const bubble = element("div", "msg", message.text);
      for (const r of message.refs) {
        bubble.append(control(r.label, "memo-ref", () => perform(() =>
          openComparisonRecord(project.id, r.source_id, r.id, r.label))));
      }
      row.append(face, bubble);
      return row;
    }));
    if (!messages.length) history.append(element("p","memo-empty","Введите имя файла, хост или идентификатор записи."));
    history.scrollTop = history.scrollHeight;
  }

  const newChat = () => api(base, {method:"POST", headers:{"Content-Type":"application/json"}, body:"{}"});
  question.oninput = () => drafts.set(current, question.value);
  byId("new-chat").onclick = () => perform(async () => {
    await refresh((await newChat()).id);
    question.focus();
  });
  async function send(text) {
    if (!text) return;
    const initial = question.value;
    if (!current) current = (await newChat()).id;
    await api(base + "/" + encodeURIComponent(current) + "/messages", {
      method:"POST", headers:{"Content-Type":"application/json"},
      body:JSON.stringify({text, source_id:context.value || null})
    });
    if (question.value === initial && text === initial.trim()) drafts.delete(current);
    else drafts.set(current, question.value);
    await refresh(current);
    question.focus();
  }
  form.onsubmit = event => {
    event.preventDefault();
    perform(() => send(question.value.trim()));
  };
  byId("memo-status").onclick = () => perform(() => send("Статус разбора"));
  await refresh(null);
  question.focus();
}
