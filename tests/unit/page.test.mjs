// Runs the script of the report page. test_page.py gives the data and starts this with node --test.
import assert from "node:assert/strict";
import fs from "node:fs";
import {test} from "node:test";
import {diagrams, problems} from "./page_geometry.mjs";
import {run} from "./page_standin.mjs";

const {template, data, order} = JSON.parse(fs.readFileSync(process.env.PAGE_DATA, "utf-8"));
const FAILED = "could not be drawn completely";
const copy = () => structuredClone(data);
const page = changed => run(template, changed || data).ids;
const tagged = (node, tag) => node.find(one => one.tag === tag);

test("the page is drawn, with the label, its reasons, and the drafts notice", () => {
  const ids = page();
  const top = ids.top.textContent;
  assert.ok(!top.includes(FAILED), top);
  assert.ok(top.includes("Label: Partial and Preliminary"));
  for (const reason of data.reasons) assert.ok(top.includes(reason.label + ": " + reason.reason));
});

test("each kind of draft gives the notice, and none gives none", () => {
  const kinds = ["severity_ratings", "attacks", "archetypes", "temporary_levels"];
  for (const kind of [...kinds, undefined]) {
    const changed = copy();
    changed.draft = Object.fromEntries(kinds.map(name => [name, name === kind ? ["X-01"] : []]));
    assert.equal(page(changed).top.textContent.includes("These are drafts"), Boolean(kind), kind);
  }
});

test("a complete result has no list of reasons", () => {
  const changed = copy();
  Object.assign(changed, {labels: ["Complete"], reasons: []});
  const top = page(changed).top.textContent;
  assert.ok(!top.includes("None"), top);
});

test("threats come by severity, each with its warnings", () => {
  const articles = tagged(page().threats, "article");
  assert.deepEqual(articles.map(node => tagged(node, "h3")[0].textContent.split(":")[0]), order);
  for (const [at, name] of order.entries()) {
    const threat = data.threats.find(one => one.id === name);
    const text = articles[at].textContent;
    assert.equal(text.includes("PEOPLE MAY BE HARMED"), threat.people_can_be_harmed, name);
    assert.equal(text.includes("Needs safety review"), threat.needs_safety_review, name);
    assert.equal(text.includes("(temporary level)"), threat.temporary_level, name);
    assert.equal(text.includes("Calculated: " + threat.score), threat.temporary_level, name);
    assert.ok(text.includes(threat.title.replaceAll("\u202e", "\\u202e")));
  }
});

test("nothing of the data is left out, and hidden characters are shown", () => {
  const ids = page();
  const all = Object.values(ids).filter(node => node !== ids.results)
    .map(node => node.textContent).join(" ");
  assert.ok(!all.includes("\u202e"));
  assert.ok(all.includes("\\u202e"));
  for (const item of data.questions) assert.ok(ids.details.textContent.includes(item.question));
  for (const item of data.informational) assert.ok(ids.informational.textContent.includes(item.title));
  for (const item of data.domains) assert.ok(ids.domains.textContent.includes(item.domain));
  for (const item of data.assumptions) assert.ok(ids.assumptions.textContent.includes(item));
  assert.ok(ids.details.textContent.includes("Also found 1"));
  assert.ok(ids.details.textContent.includes("A merged finding"));
  assert.ok(ids.threats.textContent.includes("This weakness also appears as these attacks:"));
  for (const part of [ids.informational, ids.details]) {
    assert.ok(part.textContent.includes("Searched: the gateway"));
    assert.ok(part.textContent.includes("Condition: the service runs"));
  }
});

test("data that cannot be drawn gives a warning", () => {
  const changed = copy();
  delete changed.questions;
  assert.ok(page(changed).top.textContent.includes(FAILED));
});

test("only a table that scrolls is a stop for the keyboard", () => {
  const {ids, listeners} = run(template, data);
  const boxes = ids.summary.find(node => node.attributes.class === "wide");
  assert.ok(boxes.every(node => !("tabindex" in node.attributes) && !("role" in node.attributes)));
  boxes[0].scrollWidth = 9;
  listeners.resize();
  assert.equal(boxes[0].attributes.tabindex, "0");
  assert.equal(boxes[0].attributes.role, "region");
  assert.ok(!("tabindex" in boxes[1].attributes));
  boxes[0].scrollWidth = 0;
  listeners.toggle();
  assert.ok(!("tabindex" in boxes[0].attributes));
});

// A model with all that makes drawing hard, with this many components.
function crowded(count) {
  const changed = copy(), model = changed.model;
  const types = ["internet", "edge", "application", "data", "third-party", "support"];
  model.zones = types.map(type => ({id: type, name: "The " + type + " zone ".repeat(4), type}));
  const names = ["x".repeat(90), "支付服务网关数据库系统".repeat(3), "a\u0301\u0301\u0301\u0301 \u202e".repeat(9), "Order service"];
  model.components = Array.from({length: count}, (_, at) => ({id: "c" + at, name: names[at % 4],
    kind: ["user", "service", "store", "external"][at % 4], zone: types[at % 6],
    part: at % 2 ? "orders" : "assistant", siem: ["yes", "no", "unknown"][at % 3]}));
  model.stores = [{component: "c2", data_types: ["pii"], encryption: "unknown", key_location: "unknown"}];
  // Two ways, twice the same way, inside a zone, from a box to itself, and across many zones.
  const pairs = [[0, 1], [1, 0], [0, 1], [3, 9], [2, 2], [5, 0], [0, 5], [4, 11], [1, 7], [10, 2]];
  model.flows = pairs.map(([from, to], at) => ({number: at + 1, from: "c" + from, to: "c" + to,
    use_case: names[at % 4], data_types: [], protocol: names[3], port: "unknown",
    transport: ["tls", "mtls", "clear", "unknown"][at % 4], authentication: names[0],
    authentication_check: "unknown", authorization: "none", authorization_check: "none",
    found_in: ["code", "documents", "both"][at % 3]}));
  const zone = at => types[at % 6];
  model.boundaries = pairs.filter(([from, to]) => zone(from) !== zone(to)).map(([from, to], at) => ({
    id: "TB" + (at + 1), name: "b", zones: [zone(from), zone(to)], controls: [],
    flows: model.flows.filter(flow => flow.from === "c" + from && flow.to === "c" + to).map(flow => flow.number)}))
    .filter((one, at, all) => all.findIndex(other => [...other.zones].sort().join() === [...one.zones].sort().join()) === at);
  changed.scope.parts = [["orders", names[0]], ["assistant", names[1]]].map(
    ([id, name]) => ({...data.scope.parts[0], id, name}));
  changed.gaps = [{flow: 3, gap: "transport", problem: "transport is clear", threats: ["ORD-1", "ORD-2"]},
    {flow: 1, gap: "authentication", problem: "authentication_check is unknown", threats: ["ORD-7"]},
    {component: "c2", gap: "encryption", problem: "encryption is unknown", threats: ["ORD-4"]}];
  return changed;
}

function drawn(changed) {
  const ids = page(changed);
  assert.ok(!ids.top.textContent.includes(FAILED), ids.top.textContent);
  const found = diagrams(ids);
  for (const picture of found) {
    assert.deepEqual(problems(picture), []);
    assert.equal(picture.attributes.role, "img");
    assert.match(picture.attributes["aria-label"], /tables below/);
    assert.equal(tagged(picture, "title").length, 1);
    assert.ok(!picture.textContent.includes("\u202e"));
    assert.doesNotMatch(picture.textContent, /\p{M}{3}/u); // stacked accents reach the line above
    assert.ok(picture.find(node => "style" in node.attributes).length === 0);
  }
  return found;
}

const paths = (picture, kind) => picture.find(node => node.attributes.class === kind);
const words = picture => tagged(picture, "text").map(node => node.textContent).join(" ");

test("both diagrams are drawn without overlaps", () => {
  const [flows, trust] = drawn();
  assert.equal(paths(flows, "flow").length, data.model.flows.length);
  assert.equal(paths(flows, "boundary").length, 0);
  assert.equal(paths(trust, "boundary").length, data.model.boundaries.length);
  assert.match(words(flows), /1 · TLS/);
  assert.match(words(trust), /1 · crosses TB1/);
  assert.match(words(flows), /login: OAuth token/);
  for (const node of paths(trust, "boundary")) assert.match(node.attributes.d, / C /); // curved
});

// Where the first text that matches is drawn.
const at = (picture, wanted) => {
  const node = tagged(picture, "text").find(one => wanted.test(one.textContent));
  return [Number(node.attributes.x), Number(node.attributes.y)];
};

test("zones are columns by trust, support is below, and components follow the flows", () => {
  const changed = crowded(12);
  changed.model.zones.reverse();
  const [flows] = drawn(changed);
  const columns = ["internet", "edge", "application", "data", "third-party"]
    .map(type => at(flows, new RegExp("^\\(" + type + "\\)"))[0]);
  assert.deepEqual(columns, [...columns].sort((one, other) => one - other));
  assert.ok(at(flows, /^Support access:/)[1] > at(flows, /^\(internet\)/)[1] + 100);
  const later = copy();
  later.model.components.push({...later.model.components[1], id: "first", name: "Listed first"});
  later.model.components.unshift(later.model.components.pop());
  const [second] = drawn(later);
  assert.ok(at(second, /^Listed first/)[1] > at(second, /^The api/)[1]);
});

test("only a flow from a user or a third party says how it logs in", () => {
  const changed = copy();
  const api = changed.model.components.find(item => item.id === "api");
  changed.model.components.push({...api, id: "worker", name: "Worker"});
  changed.model.flows.push({...changed.model.flows[0], number: 2, from: "api", to: "worker",
    authentication: "Service token"});
  const [flows] = drawn(changed);
  assert.match(words(flows), /OAuth token/);
  assert.ok(!words(flows).includes("Service token"));
});

test("a fault in a diagram keeps the rest of the page", () => {
  const changed = crowded(21);
  changed.scope.parts = [];
  const ids = page(changed);
  assert.ok(ids.top.textContent.includes(FAILED));
  assert.equal(tagged(ids.threats, "article").length, order.length);
  assert.ok(ids.details.textContent.includes("Proof for"));
});

test("a crowded model is drawn without overlaps", () => {
  const changed = crowded(14);
  const [flows, trust] = drawn(changed);
  assert.equal(paths(flows, "flow").length, changed.model.flows.length);
  const zones = new Map(changed.model.components.map(item => [item.id, item.zone]));
  assert.equal(paths(trust, "flow").length,
    changed.model.flows.filter(flow => zones.get(flow.from) !== zones.get(flow.to)).length);
  assert.equal(paths(trust, "boundary").length, changed.model.boundaries.length);
  const text = words(flows);
  for (const wanted of [/gap \(ORD-1, ORD-2\)/, /gap \(ORD-4\)/, /transport unknown/, /clear text/,
    /encryption: unknown/, /found only in code/, /found only in/, /to monitoring:/, /port unknown/,
    /Support access:/, /…/]) {
    assert.match(text, wanted);
  }
  assert.ok(flows.find(node => node.attributes.class === "alert").length > 2);
  // An East Asian character is twice as wide as a Latin one.
  const wide = tagged(flows, "text").find(node => /^支/.test(node.textContent));
  assert.equal(Number(wide.attributes.textLength), 2 * 7.2 * [...wide.textContent].length);
});

test("flows that share a box have their own arrowheads", () => {
  const changed = copy();
  changed.model.flows = [1, 2, 3].map(number => ({...changed.model.flows[0], number}));
  changed.model.boundaries[0].flows = [1, 2, 3];
  drawn(changed);
});

test("above 20 components there is an overview, then a pair for each part", () => {
  const found = drawn(crowded(21));
  assert.equal(found.length, 5);
  const titles = found.map(picture => tagged(picture, "title")[0].textContent);
  assert.equal(titles[0], "Overview of the parts");
  assert.match(titles[1], /^Data flow diagram: x/);
  const boxes = paths(found[0], "box").length;
  const users = crowded(21).model.components.filter(item => item.kind === "user").length;
  assert.equal(boxes, 2 + users);
  const inBoxes = found[0].children.filter(group => paths(group, "box").length);
  assert.ok(inBoxes.some(group => /gap: \d+ \(.*ORD-4/.test(words(group))), "a part hides its gaps");
  assert.equal(drawn(crowded(20)).length, 2);
});

// Follow each line as a reader does: the label above its long piece, the box at each end, and the
// side of the arrowhead. Names are short and unique here, so that a box can be told apart.
function followed(picture) {
  const boxes = picture.children.filter(group => paths(group, "box").length).map(group => {
    const rect = paths(group, "box")[0].attributes;
    return {x: +rect.x, y: +rect.y, right: +rect.x + +rect.width, bottom: +rect.y + +rect.height,
      text: words(group), alerts: group.find(node => node.attributes.class === "alert").map(node => node.textContent).join(" ")};
  });
  const at = (x, y) => boxes.find(box => (box.x === x || box.right === x) && y >= box.y && y <= box.bottom);
  const texts = picture.children.filter(node => node.tag === "text");
  const heads = picture.children.filter(node => node.attributes.class === "head");
  let above = 0;
  const lines = picture.children.filter(node => node.attributes.class === "flow").map(node => {
    const [x, y, , lane, , endY, endX] = node.attributes.d.match(/[\d.]+/g).map(Number);
    return {node, x, y, lane, endX, endY};
  }).sort((one, other) => one.lane - other.lane);
  for (const line of lines) {
    const own = texts.filter(node => +node.attributes.y > above && +node.attributes.y < line.lane);
    above = line.lane;
    line.label = own.map(node => node.textContent).join(" ");
    line.alerts = own.filter(node => node.attributes.class === "alert").map(node => node.textContent).join(" ");
    line.from = at(line.x, line.y);
    line.to = at(line.endX, line.endY);
    line.heads = heads.filter(head => head.attributes.d.startsWith("M " + line.endX + " " + line.endY + " L ")).length;
  }
  return {boxes, lines, heads};
}

// Each gap of this list, as its threats are named in a red label.
const named = list => list.map(gap => "(" + (gap.threats.join(", ") || "no threat yet") + ")").sort();
const found = text => (text.match(/\((ORD[^)]*|no threat yet)\)/g) || []).sort();

test("each line, box, and boundary shows its own flow, component, and gaps", () => {
  const changed = crowded(14), model = changed.model;
  for (const item of model.components) item.name = "N" + item.id + "x";
  changed.gaps.push({flow: 4, gap: "authorization", problem: "authorization_check is none", threats: []});
  const component = new Map(model.components.map(item => [item.id, item]));
  const type = new Map(model.zones.map(zone => [zone.id, zone.type]));
  const idOf = box => model.components.find(item => box.text.startsWith(item.name + " ")).id;
  const words = {tls: / TLS/, mtls: /mTLS/, clear: /clear text/, unknown: /transport unknown/};
  const [flows, trust] = drawn(changed);
  for (const [picture, crosses] of [[flows, false], [trust, true]]) {
    const wanted = model.flows.filter(flow => !crosses
      || component.get(flow.from).zone !== component.get(flow.to).zone);
    const {boxes, lines, heads} = followed(picture);
    assert.equal(heads.length, lines.length);
    assert.deepEqual(lines.map(line => parseInt(line.label, 10)).sort((a, b) => a - b),
      wanted.map(flow => flow.number));
    for (const line of lines) {
      const flow = wanted.find(one => one.number === parseInt(line.label, 10));
      const source = component.get(flow.from);
      const enters = ["user", "external"].includes(source.kind)
        || ["internet", "third-party"].includes(type.get(source.zone));
      assert.deepEqual([idOf(line.from), idOf(line.to), line.heads], [flow.from, flow.to, 1], line.label);
      assert.equal(line.label.includes("login: "), enters, line.label);
      if (!crosses || enters) assert.match(line.label, words[flow.transport]);
      if (flow.transport !== "mtls") assert.doesNotMatch(line.label, /mTLS/);
      assert.deepEqual(found(line.alerts), named(changed.gaps.filter(gap => gap.flow === flow.number)), line.label);
    }
    if (!crosses) {
      for (const box of boxes) {
        assert.deepEqual(found(box.alerts), named(changed.gaps.filter(gap => gap.component === idOf(box))), box.text);
      }
    }
  }
  // Each boundary stands between the columns of its two zones.
  const column = id => +paths(trust, "zone")[["internet", "edge", "application", "data", "third-party"]
    .indexOf(type.get(id))].attributes.x + 6;
  for (const boundary of model.boundaries.filter(one => one.zones.every(id => type.get(id) !== "support"))) {
    const label = tagged(trust, "text").find(node => node.textContent === boundary.id);
    const middle = +label.attributes.x + Number(label.attributes.textLength) / 2;
    const [left, right] = boundary.zones.map(column).sort((a, b) => a - b);
    assert.ok(middle > left + 200 && middle < right, boundary.id);
    assert.ok(middle > right - 200, boundary.id + " is not beside the farther zone");
  }
});

test("in the overview, the two directions between two boxes are two lines", () => {
  const changed = crowded(21), model = changed.model;
  for (const item of model.components) item.name = "N" + item.id + "x";
  changed.scope.parts = changed.scope.parts.map(part => ({...part, name: "P" + part.id}));
  const key = id => {
    const item = model.components.find(one => one.id === id);
    return item.kind === "user" ? item.name : "P" + item.part;
  };
  const wanted = {};
  for (const flow of model.flows.filter(one => key(one.from) !== key(one.to))) {
    (wanted[key(flow.from) + ">" + key(flow.to)] ||= []).push(flow.number);
  }
  assert.ok(Object.keys(wanted).includes("Nc0x>Porders") && Object.keys(wanted).includes("Porders>Nc0x"));
  const got = {};
  for (const line of followed(drawn(changed)[0]).lines) {
    const [from, to] = [line.from, line.to].map(box => box.text.split(" ")[0]);
    assert.equal(line.heads, 1);
    got[from + ">" + to] = line.label.replace(/ gap: .*/, "").match(/\d+/g).map(Number);
  }
  assert.deepEqual(got, wanted);
});

test("two support zones are named in their boxes", () => {
  const changed = crowded(12), model = changed.model;
  assert.ok(!words(drawn(changed)[0]).includes("zone: "));
  model.zones.push({id: "desk", name: "Second desk", type: "support"});
  model.components.push({...model.components[5], id: "c99", zone: "desk"});
  const text = words(drawn(changed)[0]);
  assert.match(text, /zone: Second desk/);
  assert.match(text, /zone: The support zone/);
});

test("the trust boundary diagram says that a line can pass other boundaries", () => {
  const texts = page().drawings.find(node => node.attributes.class === "lead").map(node => node.textContent);
  assert.deepEqual(texts.map(text => text.includes("Only the label says which boundary")), [false, true]);
});

test("a long protocol text cannot push the port or the transport out of a label", () => {
  const changed = copy();
  changed.model.flows[0].protocol = "AMQP over websockets with something very long ".repeat(3);
  for (const picture of drawn(changed)) assert.match(words(picture), /port 443/);
  assert.match(words(drawn(changed)[1]), /port 443, TLS/);
});

test("the draft of the system model has the diagrams and tables, and no threats", () => {
  const ids = page({draft_model: true, scope: data.scope,
    model: {...data.model, missing_artifacts: ["network design"]},
    gaps: [{flow: 1, gap: "transport", problem: "transport is clear", threats: []}]});
  assert.ok(ids.top.textContent.includes("DRAFT system model"));
  assert.ok(ids.top.textContent.includes("No attack has been checked"));
  assert.ok(!ids.top.textContent.includes(FAILED));
  assert.equal(diagrams(ids).length, 2);
  assert.ok(ids.diagrams.textContent.includes("no threat yet"));
  assert.ok(ids.top.textContent.includes("network design"));
  for (const name of ["sections", "summary", "threats", "domains", "details"]) {
    assert.equal(ids[name].attributes.hidden, "", name);
  }
  for (const name of ["summary", "threats", "details"]) assert.equal(ids[name].children.length, 0, name);
});

test("a repeat shows its status, component, level, and score", () => {
  const changed = copy();
  const threat = changed.threats.find(one => one.also_found.length);
  threat.status = "needs confirmation";
  Object.assign(threat.also_found[0], {status: "confirmed", component: "worker", level: "Low", score: 2.5});
  changed.counts.repeats = 3;
  const ids = page(changed);
  assert.ok(ids.threats.textContent.includes("A merged finding (confirmed, component worker, Low, score 2.5)"));
  assert.ok(ids.threats.textContent.includes("is shown as needs confirmation, but the same weakness is confirmed"));
  assert.ok(ids.top.textContent.includes("3 repeats of these threats are listed inside them."));
});
