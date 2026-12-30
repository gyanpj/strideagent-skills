// Works out from the drawn coordinates whether anything in a diagram overlaps something else.
const number = (node, name) => Number(node.attributes[name]);

const meet = (one, other) => one[0] < other[2] && other[0] < one[2]
  && one[1] < other[3] && other[1] < one[3];
const inside = (one, other) => one[0] >= other[0] && one[1] >= other[1]
  && one[2] <= other[2] && one[3] <= other[3];
const textArea = node => [number(node, "x"), number(node, "y") - 11,
  number(node, "x") + number(node, "textLength"), number(node, "y") + 3];

// The points of a path that has only M, L, H, V, and C. A curve gives the area around it.
function points(path) {
  const found = [];
  let x = 0, y = 0;
  for (const [, command, rest] of path.matchAll(/([MLHVZC])([^MLHVZC]*)/g)) {
    const values = rest.trim().split(/\s+/).map(Number);
    if (command === "M" || command === "L") [x, y] = values;
    else if (command === "H") [x] = values;
    else if (command === "V") [y] = values;
    else continue;
    found.push([x, y]);
  }
  return found;
}

// A cubic curve stays within 0.29 of the distance of its two control points to the straight line.
function curveArea(path) {
  const [x0, y0, x1, y1, x2, y2, x3, y3] = path.match(/-?[\d.]+/g).map(Number);
  const flat = Math.abs(y3 - y0) < Math.abs(x3 - x0);
  const bend = flat ? Math.max(Math.abs(y1 - y0), Math.abs(y2 - y0)) * 0.29
    : Math.max(Math.abs(x1 - x0), Math.abs(x2 - x0)) * 0.29;
  return flat ? [x0, y0 - bend, x3, y0 + bend] : [x0 - bend, y0, x0 + bend, y3];
}

// Return what is wrong in one svg element, as texts. An empty list means that nothing is.
export function problems(picture) {
  const found = [], boxes = [], texts = [], lines = [], heads = [], curves = [];
  const [, , width, height] = picture.attributes.viewBox.split(" ").map(Number);
  const page = [0, 0, width, height];
  for (const group of picture.children) {
    const rect = group.children.find(node => node.attributes.class === "box");
    const area = rect && [number(rect, "x"), number(rect, "y"),
      number(rect, "x") + number(rect, "width"), number(rect, "y") + number(rect, "height")];
    if (area) boxes.push(area);
    for (const node of group.find(one => one.tag === "text")) {
      texts.push({area: textArea(node), box: area, text: node.textContent});
    }
    for (const node of group.find(one => one.tag === "path")) {
      if (node.attributes.class === "flow") lines.push(points(node.attributes.d));
      if (node.attributes.class === "boundary") curves.push(curveArea(node.attributes.d));
      if (node.attributes.class === "head") heads.push(points(node.attributes.d));
    }
  }
  const pairs = (list, test, message) => list.forEach((one, at) => list.slice(at + 1).forEach(
    other => test(one, other) && found.push(message + ": " + JSON.stringify([one, other]))));
  pairs(boxes, meet, "boxes overlap");
  pairs(texts, (one, other) => meet(one.area, other.area), "texts overlap");
  for (const {area, box, text} of texts) {
    if (!inside(area, page)) found.push("text leaves the drawing: " + text);
    if (box ? !inside(area, box) : boxes.some(one => meet(area, one))) {
      found.push("text leaves or enters a box: " + text);
    }
    if (curves.some(curve => meet(area, curve))) found.push("boundary through text: " + text);
  }
  for (const curve of curves) {
    if (!inside(curve, page)) found.push("boundary leaves the drawing: " + curve);
    if (boxes.some(one => meet(curve, one))) found.push("boundary through a box: " + curve);
  }
  const segments = lines.flatMap((line, flow) => line.slice(1).map((end, at) => {
    const start = line[at];
    return {flow, flat: start[1] === end[1], ends: [start, end],
      area: [Math.min(start[0], end[0]), Math.min(start[1], end[1]),
        Math.max(start[0], end[0]), Math.max(start[1], end[1])]};
  }));
  const thin = ({area}) => [area[0] - 0.5, area[1] - 0.5, area[2] + 0.5, area[3] + 0.5];
  const onEdge = ([x, y]) => boxes.some(box => (x === box[0] || x === box[2])
    && y > box[1] && y < box[3]);
  for (const line of lines) {
    if (!onEdge(line[0]) || !onEdge(line[line.length - 1])) found.push("line misses its box: " + line);
  }
  for (const segment of segments) {
    if (!inside(segment.area, page)) found.push("line leaves the drawing: " + segment.area);
    // Touching the edge of its own box is how a line starts and ends.
    if (boxes.some(box => meet(segment.area, [box[0] + 0.1, box[1], box[2] - 0.1, box[3]])
      || meet(thin(segment), [box[0] + 1, box[1] + 1, box[2] - 1, box[3] - 1]))) {
      found.push("line through a box: " + segment.area);
    }
    for (const {area, text} of texts) {
      if (meet(thin(segment), area)) found.push("line through text: " + text);
    }
    for (const curve of curves) {
      const along = curve[2] - curve[0] < curve[3] - curve[1] ? !segment.flat : segment.flat;
      if (along && meet(thin(segment), curve)) found.push("line along a boundary: " + segment.area);
    }
  }
  // Two lines may cross, but never run along each other, or turn on each other.
  pairs(segments, (one, other) => {
    if (one.flow === other.flow) return false;
    const at = one.flat ? 1 : 0, along = 1 - at;
    const close = one.flat === other.flat && Math.abs(one.ends[0][at] - other.ends[0][at]) < 3
      && Math.min(one.area[along + 2], other.area[along + 2])
        > Math.max(one.area[along], other.area[along]) - 1;
    const touches = (a, b) => a.ends.some(([x, y]) => x >= b.area[0] - 1 && x <= b.area[2] + 1
      && y >= b.area[1] - 1 && y <= b.area[3] + 1);
    return close || touches(one, other) || touches(other, one);
  }, "lines run together");
  const around = head => [Math.min(...head.map(p => p[0])), Math.min(...head.map(p => p[1])),
    Math.max(...head.map(p => p[0])), Math.max(...head.map(p => p[1]))];
  pairs(heads.map(around), meet, "arrowheads overlap");
  return found;
}

// The svg elements of all diagrams on a page that run() made.
export function diagrams(ids) {
  return ids.drawings.find(node => node.tag === "svg" && node !== ids.blank);
}
