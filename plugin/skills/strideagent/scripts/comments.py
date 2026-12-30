"""Tell comments from code, and prose from code, in the files that evidence cites.

This is a small scanner that knows comment marks and simple strings, not a parser. Where it cannot
decide, text counts as code. Each line is read once from left to right, so that a hostile line
takes no longer than any other text of the same size.
"""
import os
import re

# Characters that a reader cannot see. Neither a quote nor a comment mark is hidden by them.
INVISIBLE = re.compile("[\x7f\xad\u034f\u061c\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e"
                       "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb"
                       "\U000e0000-\U000e007f]")
BLANK = "\0"  # stands for a character of a comment. A text file never holds it
PROSE_ENDINGS = (".md .markdown .mdx .rst .adoc .asciidoc .org .textile .rdoc .txt .csv .tsv .log "
                 ".rtf .tex").split()
PROSE_NAMES = re.compile(r"(readme|licen[cs]e|changelog|changes|contributing|notice|authors|"
                         r"copying|code_of_conduct|history|todo)([.-].*)?")
MARKUP = (".html", ".htm", ".xml")  # a README in these is still prose
# For a file of an unknown type: a line that begins like this is taken as a comment.
ANY_MARK = re.compile(r"\s*(?:#|//|/\*|\*|<!--|--|;|%|\{-|\(\*|::|(?i:rem)\s)")


def pairs(text):
    return [tuple(pair.split()) for pair in text.split(",") if pair]


class Style:
    """How one family of languages writes comments and strings.

    line: marks that start a comment anywhere. spaced: only at the start, or after a space or ;.
    first: only at the start of a line. block: pairs of marks. quotes: strings within a line.
    text: pairs of strings that can go over lines, with escapes. raw: the same without escapes.
    escape: the character that escapes a mark that would end a string.
    """

    def __init__(self, line="", spaced="", first="", block="", quotes="", text="", raw="",
                 skip=r"\\.", escape="\\", docstrings=False, ruby=False):
        self.ends = {start: ("comment", end, "") for start, end in pairs(block)}
        self.ends.update((start, ("string", end, escape)) for start, end in pairs(text))
        self.ends.update((start, ("string", end, "")) for start, end in pairs(raw))
        marks = [re.escape(mark) for mark in line.split()]
        marks += [r"(?<![^\s;])" + re.escape(mark) for mark in spaced.split()]
        groups = [("open", [re.escape(mark) for mark in sorted(self.ends, key=len, reverse=True)]),
                  ("skip", [skip] if skip else []),
                  ("line", marks), ("quote", [f"[{quotes}]"] if quotes else [])]
        self.token = re.compile("|".join(f"(?P<{name}>{'|'.join(found)})"
                                         for name, found in groups if found) or r"(?!)")
        self.first = re.compile(r"\s*(?:" + "|".join(map(re.escape, first.split())) + ")") if (
            first) else None
        self.escape, self.docstrings, self.ruby = escape, docstrings, ruby


C_BLOCK, TRIPLE = "/* */", '""" """,\'\'\' \'\'\''
C_LIKE = Style("//", block=C_BLOCK, quotes="\"'")
JAVA_LIKE = Style("//", block=C_BLOCK, quotes="\"'", text=TRIPLE)
HASH = Style(spaced="#", quotes="\"'")
STYLES = {ending: style for endings, style in (
    (".c .h .cc .cpp .hpp .m .mm .proto .sol .css", C_LIKE),
    (".java .kt .kts .swift .scala .dart .groovy .gradle jenkinsfile .bicep", JAVA_LIKE),
    (".cs", Style("//", block=C_BLOCK, quotes="\"'", raw='@" ",""" """')),
    (".rs", Style("//", block=C_BLOCK, text='" "', skip=r"\\.|'(?:\\.[^'\\]{0,8}|[^'\\])'")),
    (".js .jsx .mjs .cjs .ts .tsx .mts .cts .json .jsonc .json5 .scss .less",
     Style("//", block=C_BLOCK, quotes="\"'", text="` `")),
    (".vue .svelte .cshtml .razor .jsp .erb .astro",
     Style("//", block="/* */,<!-- -->,@* *@,<%-- --%>,<%# %>", quotes="\"'", text="` `")),
    (".go", Style("//", block=C_BLOCK, quotes="\"'", raw="` `")),
    (".py .pyi", Style("#", quotes="\"'", text=TRIPLE, docstrings=True)),
    (".rb vagrantfile rakefile gemfile podfile", Style("#", text="\" \",' '", ruby=True)),
    (".sh .bash .zsh .ksh", Style(spaced="#", text='" "', raw="' '")),
    # #[ starts a PHP attribute, not a comment.
    (".php", Style("// #", block="/* */,<!-- -->,{{-- --}}", text="\" \",' '", skip=r"\\.|\#\[")),
    (".tf .tfvars .hcl", Style("# //", block=C_BLOCK, quotes='"')),
    (".sql", Style("--", block=C_BLOCK, raw="' ',\" \"", skip="")),
    (".ps1 .psm1 .psd1", Style("#", block="<# #>", text='" "', raw="' '", skip="`.", escape="`")),
    (".yaml .yml .conf dockerfile containerfile .dockerfile makefile gnumakefile .mk .gitignore "
     ".dockerignore .service", HASH),
    (".toml pipfile", Style("#", quotes="\"'", text=TRIPLE)),
    (".cmake cmakelists.txt", Style("#", block="#[[ ]]", raw='" "')),
    (".r .ex .exs .pl .pm .graphql .gql requirements.txt .lock",
     Style("#", quotes="\"'", text='""" """')),
    (".xml .html .htm .config .csproj .vbproj .fsproj .props .targets .xaml .svg .xsd .wsdl "
     ".plist", Style(block="<!-- -->", skip="")),
    (".properties", Style(first="# !", skip="")),
    (".ini .cfg .cnf", Style(first="# ;", skip="")),
    (".lua", Style("--", block="--[[ ]]", quotes="\"'", raw="[[ ]]")),
    (".hs .elm", Style("--", block="{- -}", quotes='"')),
    (".ml .mli .fs .fsx", Style("//", block="(* *)", quotes='"')),
    (".clj .cljs .lisp .el .scm", Style(";", quotes='"')),
    (".erl .hrl", Style("%", quotes="\"'")),
    (".vb .vbs", Style("'", quotes='"', skip="")),
    (".bat .cmd", Style(first=":: rem REM Rem @rem @REM", skip="")),
    ("go.mod", Style("//")),
) for ending in endings.split()}


def squeeze(text):
    """Remove spacing and invisible characters, so that a quote matches however it is laid out."""
    return "".join(INVISIBLE.sub("", text).split())


def names_of(path):
    name = path.rsplit("/", 1)[-1].lower()
    return name, os.path.splitext(name)[1] or name


def style_of(path):
    """Return how the file writes comments, or None if that is not known."""
    name, ending = names_of(path)
    first = name.split(".", 1)[0]
    if name.startswith("requirements") and ending == ".txt":
        name = "requirements.txt"
    elif first in ("dockerfile", "containerfile", "makefile", "jenkinsfile"):
        name = first
    return STYLES.get(name) or STYLES.get(ending)


def is_prose(path, dependency_list):
    """Tell whether the file is a document for people, not code or config."""
    name, ending = names_of(path)
    if name == "cmakelists.txt" or (ending == ".txt" and dependency_list):
        return False
    if PROSE_NAMES.fullmatch(name) and (ending in MARKUP or ending not in STYLES):
        return True
    return ending in PROSE_ENDINGS


def closing(line, mark, start, escape):
    """Return where the mark that ends a comment or string begins, or -1."""
    at = line.find(mark, start)
    while escape and at >= 0:
        escapes = 0
        while at - escapes > start and line[at - escapes - 1] == escape:
            escapes += 1
        if escapes % 2 == 0:
            break
        at = line.find(mark, at + 1)
    return at


def scan_line(line, style, state, previous):
    """Return (comment spans, the state after the line). state is None or (kind, end, escape)."""
    spans, position, dead = [], 0, set()
    if state and state[0] == "lines":  # Ruby: whole lines up to =end
        return [(0, len(line))], None if line.startswith(state[1]) else state
    if not state:
        if style.ruby and re.match(r"=begin(?!\w)", line):
            return [(0, len(line))], ("lines", "=end", "")
        if style.first and style.first.match(line):
            return [(0, len(line))], None
    opened = 0  # where the comment that is open began, on this line
    while position <= len(line):
        if state:
            kind, mark, escape = state
            end = closing(line, mark, position, escape)
            position = len(line) if end < 0 else end + len(mark)
            if kind == "comment":
                spans.append((opened, position))
            if end < 0:
                break
            state = None
        found = style.token.search(line, position)
        if not found:
            break
        start, position, text = found.start(), found.end(), found[0]
        if found.lastgroup == "line":
            spans.append((start, len(line)))
            break
        if found.lastgroup == "open":
            state, opened = style.ends[text], start
            # A string that starts a line after "def ...:", or first in the file, is a docstring.
            if (style.docstrings and text in ('"""', "'''") and previous in ("", ":")
                    and line[:start].strip().lower() in ("", "r", "u", "b", "f", "rb")):
                state = "comment", text, style.escape
        elif found.lastgroup == "quote" and text not in dead:
            end = closing(line, text, position, style.escape)
            if end < 0:
                dead.add(text)  # an apostrophe, for example. Do not look for its end again
            else:
                position = end + 1
    return spans, state


def mask(lines, path):
    """Return the lines with each visible character of a comment replaced by BLANK."""
    style = style_of(path)
    if not style:
        return [re.sub(r"\S", BLANK, line) if ANY_MARK.match(line) else line for line in lines]
    result, state, previous = [], None, ""
    search, plain = style.token.search, not (style.first or style.ruby)
    for line in lines:
        if plain and not state and not search(line):  # most lines: nothing to look at
            spans = ()
        else:
            spans, state = scan_line(line, style, state, previous)
        if spans:
            parts, done = [], 0
            for start, end in spans:
                parts += [line[done:start], re.sub(r"\S", BLANK, line[start:end])]
                done = end
            line = "".join(parts) + line[done:]
        result.append(line)
        if style.docstrings:
            code = line.replace(BLANK, "").strip()
            previous = code[-1] if code else previous
    return result
