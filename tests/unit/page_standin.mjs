// A small stand-in for document, so that node can run the script of the report page without a
// browser. It has only what that script uses.
import fs from "node:fs";
import vm from "node:vm";

export class Node {
  constructor(tag, namespace = "html") {
    Object.assign(this, {tag, namespaceURI: namespace, attributes: {}, children: [], text: "",
      scrollWidth: 0, clientWidth: 0, open: false});
  }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  removeAttribute(name) { delete this.attributes[name]; }
  appendChild(node) { this.children.push(node); return node; }
  set textContent(value) { this.children = []; this.text = String(value); }
  get textContent() { return this.text + this.children.map(node => node.textContent).join(" "); }
  // This node and all below it.
  *all() {
    yield this;
    for (const node of this.children) yield* node.all();
  }
  find(test) { return Array.from(this.all()).filter(test); }
}

// Run the script of the template on data. Returns the elements that have an id, and what listens.
export function run(template, data) {
  const page = fs.readFileSync(template, "utf-8");
  const script = page.match(/<script>([\s\S]*?)<\/script>/)[1];
  const ids = {}, listeners = {};
  for (const [, tag, id] of page.replace(script, "").matchAll(/<(\w+)[^>]*? id="([a-z]+)"/g)) {
    ids[id] = new Node(tag, tag === "svg" ? "svg" : "html");
  }
  ids.drawings.appendChild(ids.blank);
  ids.diagrams.appendChild(ids.drawings);
  ids.results.textContent = JSON.stringify(data);
  const roots = () => Object.values(ids).filter(node => node !== ids.drawings && node !== ids.blank);
  const listen = (name, action) => { listeners[name] = action; };
  const document = {
    getElementById: id => ids[id] ?? null,
    createElement: tag => new Node(tag),
    createElementNS: (namespace, tag) => new Node(tag, namespace),
    querySelectorAll: wanted => roots().flatMap(root => root.find(node => wanted === "details"
      ? node.tag === "details" : node.attributes.class === wanted.slice(1))),
    addEventListener: listen,
  };
  vm.runInNewContext(script, {document, Node, window: {addEventListener: listen}});
  return {ids, listeners};
}
