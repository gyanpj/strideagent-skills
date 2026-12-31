"""Open folders and files without leaving a chosen folder.

On macOS and Linux every item is opened by name inside a folder that is already open, and links are
refused, so an item swapped for a link after it was listed cannot lead elsewhere. Windows does not
offer this. There, each item is checked, opened, and verified before it is read: it must be the one
at that path, and every folder above it must still be the one that was listed. This stops a swap,
but not a program that swaps folders back and forth at exactly the right moments.
"""
import contextlib
import errno
import functools
import hashlib
import json
import os
import re
import secrets
import stat
import sys

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # the installed folder
HANDLES = ({os.open, os.stat, os.link, os.unlink, os.mkdir, os.rmdir} <= os.supports_dir_fd
           and os.scandir in os.supports_fd and hasattr(os, "O_NOFOLLOW"))
SAFE = sum(getattr(os, name, 0) for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_BINARY"))
REPARSE = 0x400  # Windows: a symbolic link, a junction, or another kind of redirection
TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int,
         "number": (int, float)}
MAX_SHARED = 8 * 1024 * 1024  # bytes. No shared file is larger
MAX_ALLOWED = 200  # characters of allowed values shown in a message
# Where each shared file that a command uses is.
SHARED = {"secrets": "assets/rules/secrets.json", "skip": "assets/rules/skip.json",
          "attacks": "assets/catalog/attacks.json", "archetypes": "references/archetypes.json",
          "questions": "assets/catalog/questions.json", "cvss": "assets/rules/cvss.json",
          "prices": "assets/rules/prices.json",
          "template": "assets/report/template.html"}
# What nobody can see: spaces, and characters without a shape. Written out, so that every language
# and version agrees. A text with nothing else counts as empty.
BLANK = re.compile("[\0-\x20\x7f-\xa0\xad\u034f\u061c\u115f\u1160\u1680\u17b4\u17b5\u180b-\u180f"
                   "\u2000-\u200f\u2028-\u202f\u205f-\u206f\u2800\u3000\u3164\ufe00-\ufe0f\ufeff"
                   "\uffa0\ufff0-\ufffb\U0001bca0-\U0001bca3\U0001d159\U0001d173-\U0001d17a"
                   "\U000e0000-\U000e0fff]*")
PLAIN = re.compile(r"[A-Z][A-Z0-9]{0,9}-[0-9]{2,3}|[a-z_]{1,30}")  # record IDs and field names


class Stop(Exception):
    """Ends the command. The message must already be safe to print."""

    def __init__(self, message, code=1):
        super().__init__(message)
        self.code = code


def say(message):
    """Print a message for the user. If nobody can see it, nothing else changes."""
    with contextlib.suppress(OSError, AttributeError, ValueError):  # stderr can be closed, or None
        sys.stderr.write(f"sa.py: {message}\n")


def warn(message):
    say(f"warning: {message}")


class Changed(Exception):
    """An item is no longer what it was when its folder was listed."""


def name_pattern(names):
    """Match a whole name, ignoring case. Only * is special, as rules/skip.json says."""
    return re.compile("|".join(".*".join(map(re.escape, name.split("*"))) for name in names),
                      re.IGNORECASE | re.DOTALL)


def plain(text):
    """Return a short ID or field name, or None for a text that is unsafe to repeat in a message."""
    return text if isinstance(text, str) and PLAIN.fullmatch(text) else None


def inner(value, where):
    """Yield (item, where it is) for all in a list or object. The place is safe to print."""
    if isinstance(value, list):
        for index, item in enumerate(value):
            name = plain(item.get("id")) if isinstance(item, dict) else None
            yield item, f"{where}[{index}] ({name})" if name else f"{where}[{index}]"
    elif isinstance(value, dict):
        for key, item in value.items():
            name = plain(key) or "(not shown)"
            yield item, name if where == "top level" else f"{where}.{name}"


def value_key(value):
    """Return a hashable key that is equal for equal JSON values, so 1 is 1.0 but not true."""
    if isinstance(value, dict):
        return frozenset((name, value_key(item)) for name, item in value.items())
    if isinstance(value, list):
        return tuple(map(value_key, value))
    return (bool, value) if isinstance(value, bool) else value


def is_type(value, kind):
    """Tell whether a JSON value has a type. Here true is not a number, and 1.0 no integer."""
    return isinstance(value, TYPES[kind]) and (kind == "boolean" or not isinstance(value, bool))


def is_blank(text):
    return bool(BLANK.fullmatch(text))


def allowed(schema):
    """Return the values that a schema allows, for a message. They come from the schema only."""
    listed = ", ".join(map(str, schema.get("enum", [])))
    cut = listed if len(listed) <= MAX_ALLOWED else listed[:MAX_ALLOWED] + "..."
    return f": use one of {cut}" if listed else ""


def schema_problems(value, schema, where="top level"):
    """Yield (record, rule, detail) for the part of JSON Schema that schemas/ uses.

    The schema must be one that check_schema() in scripts/validate-catalog accepts.
    """
    kind = schema.get("type")
    if kind and not is_type(value, kind):
        yield where, "type", f"expected {kind}"
        return
    if "const" in schema and value_key(value) != value_key(schema["const"]):
        yield where, "const", f"expected {schema['const']!r}"
    if "enum" in schema and value_key(value) not in map(value_key, schema["enum"]):
        yield where, "allowed values", "this value is not allowed" + allowed(schema)
    if "minimum" in schema and value < schema["minimum"]:
        yield where, "minimum", f"number is below {schema['minimum']}"
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            yield where, "minLength", f"text is shorter than {schema['minLength']}"
        if len(value) > schema.get("maxLength", len(value)):
            yield where, "maxLength", f"{len(value)} characters, longer than {schema['maxLength']}"
        # Unlike in JSON Schema, $ would also match before a line break at the end.
        if not re.search(re.sub(r"\$$", r"\\Z", schema.get("pattern", "")), value):
            yield where, "pattern", f"text does not match {schema['pattern']}"
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            yield where, "minItems", f"list has fewer than {schema['minItems']} item(s)"
        if len(value) > schema.get("maxItems", len(value)):
            yield where, "maxItems", f"list has more than {schema['maxItems']} item(s)"
            return  # do not look at what is too much
        if schema.get("uniqueItems") and len(set(map(value_key, value))) < len(value):
            yield where, "uniqueItems", "list repeats an item"
        for item, child in inner(value, where):
            yield from schema_problems(item, schema.get("items", {}), child)
    if isinstance(value, dict):
        fields = schema.get("properties", {})
        for key in schema.get("required", []):
            if key not in value:
                yield where, "required", f"{key!r} is missing" + allowed(fields.get(key, {}))
        for key, item in value.items():
            if key in fields:
                child = key if where == "top level" else f"{where}.{key}"
                yield from schema_problems(item, fields[key], child)
            elif schema.get("additionalProperties") is False:
                yield where, "unknown field", plain(key) or "its name is not shown"


def number(text):
    """Convert a JSON number. Long ones are refused first, because converting them is slow."""
    if len(text) > 30 or not abs(float(text)) < float("inf"):  # also refuses NaN
        raise ValueError("a number is too long or not finite")
    return float(text) if set(text) & set(".eE") else int(text)


def parse_json(raw):
    """Parse the bytes of a JSON file. Raises ValueError or RecursionError if it is not usable."""
    repeated = {}  # by its id(), each object with the same key twice

    def unique_keys(pairs):
        data = dict(pairs)
        if len(data) != len(pairs):
            repeated[id(data)] = data
        return data

    def find(value, where):
        """Yield where such an object is. One inside a value that a second key replaced is lost."""
        if id(value) in repeated:
            yield where
        for item, child in inner(value, where):
            yield from find(item, child)

    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys, parse_int=number,
                      parse_float=number, parse_constant=number)
    if repeated:
        raise ValueError(f"an object has the same key twice: {next(find(data, 'top level'))}")
    return data


def compiled(pattern, where, flags=0):
    try:
        return re.compile(pattern, flags)
    except (re.error, Warning, OverflowError, RecursionError, TypeError, ValueError) as error:
        raise ValueError(f"{where}: bad pattern: {error}") from None


def rule_patterns(rules, where):
    """Compile the patterns in rules/secrets.json, and the one for values that are no secrets.

    Raises ValueError if one is not usable. This is the only place that compiles them.
    """
    try:
        patterns = [compiled(rule["regex"], where, re.ASCII) for rule in rules["patterns"]]
        if any(rule["group"] > pattern.groups
               for rule, pattern in zip(rules["patterns"], patterns)):
            raise ValueError(f"{where}: a pattern does not have the group that it names")
        return patterns, compiled(rules["not_secret"]["regex"], where, re.ASCII)
    except (LookupError, TypeError) as error:
        raise ValueError(f"{where} is not usable: {error!r}") from None


def filled_in(schema, shared):
    """Replace each {"$ref": "#/$defs/NAME"} by that definition. One in a definition stays."""
    if isinstance(schema, list):
        return [filled_in(item, shared) for item in schema]
    if not isinstance(schema, dict):
        return schema
    if len(schema) == 1 and isinstance(schema.get("$ref"), str):
        return shared.get(schema["$ref"].replace("#/$defs/", "", 1), schema)
    return {key: filled_in(item, shared) for key, item in schema.items()}


def open_shared(path, flags):
    """Open a file for open(). A pipe in its place must not make the program wait."""
    handle = os.open(path, flags | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise OSError(errno.EINVAL, "Not a regular file")
        return handle
    except BaseException:
        close(handle, os.path.basename(path))
        raise


def installed_files(skill):
    """Yield (path, content, problem or None) for each shared file of an installed skill.

    A file is right only if it has the SHA-256 in shipped.py. Its content is not judged here:
    scripts/validate-catalog did that before scripts/sync-assets wrote the SHA-256. Each command
    and the health check use this for all files, so they accept and refuse the same packages.
    """
    try:
        from shipped import HASHES
    except (ImportError, SyntaxError, ValueError):
        yield "scripts/shipped.py", None, "it does not list the shared files"
        return
    for path, expected in HASHES.items():  # None stands for a file that must not be there
        found, content, problem = None, None, "its content is not that of this version"
        try:
            with open(os.path.join(skill, path), "rb", opener=open_shared) as stream:
                content = stream.read(MAX_SHARED + 1)
            if len(content) > MAX_SHARED:
                raise OSError(errno.EFBIG, f"it is larger than {MAX_SHARED:,} bytes")
            found = hashlib.sha256(content).hexdigest()
        except FileNotFoundError as error:
            problem = error.strerror
        except OSError as error:
            found, problem = "unknown", error.strerror or "it cannot be read"
        yield path, content, None if found == expected else problem


@functools.cache
def installed():
    """Read all shared files once. Return their contents, or stop if any of them is not right."""
    contents = {}
    for path, content, problem in installed_files(SKILL):
        if problem:
            raise Stop(f"the installed file {path} is missing or not usable ({problem}). Install "
                       "the skill again")
        contents[path] = content
    return contents


@functools.cache
def load_schema(name):
    schema = parse_json(installed()[f"assets/schemas/{name}.schema.json"])
    # results.json holds model.json and usage.json as they are, so it has their schemas.
    others = {f"{one}.schema.json": load_schema(one)
              for one in (("model", "usage") if name == "results" else ())}
    return filled_in(schema, {**schema.get("$defs", {}), **others})


@functools.cache
def load_shared(name):
    """Return the data of a shared file, and its SHA-256."""
    raw = installed()[SHARED[name]]
    return parse_json(raw), hashlib.sha256(raw).hexdigest()


def load_rules(name):
    return load_shared(name)[0]


def is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & REPARSE)


def is_same(info, other):
    """Tell whether both describe one item that is not a link. Inode 0 means unknown."""
    return bool(info.st_ino) and not is_link(info) and os.path.samestat(info, other)


def close(handle, name):
    """Close a file or folder. An error here must not replace the outcome, or hide its cause."""
    try:
        os.close(handle)
    except OSError as error:
        from redact import cause, shown  # not above, because redact imports this module
        warn(f"{shown(name)} could not be closed properly: {cause(error)}. This did not change the "
             "result")


class Folder(contextlib.AbstractContextManager):
    """An open folder: a chosen one, by its resolved path, or one inside another open folder."""

    def __init__(self, name, outer=None):
        self.outer, self.handle = outer, None
        self.path = os.path.join(outer.path, name) if outer else name
        if HANDLES:
            self.handle = os.open(name, os.O_RDONLY | os.O_DIRECTORY | SAFE,
                                  dir_fd=outer.handle if outer else None)
            try:
                self.info = os.fstat(self.handle)
            except BaseException:
                close(self.handle, os.path.basename(self.path))
                raise
        else:
            self.info = os.lstat(self.path)
            if not stat.S_ISDIR(self.info.st_mode):
                raise Changed
            self.verify()  # also refuses a link

    def __exit__(self, *_):
        if self.handle is not None:
            close(self.handle, os.path.basename(self.path))

    def verify(self):
        """Without folder handles, raise unless this folder and those above it are the same."""
        folder = None if HANDLES else self
        while folder:
            if not is_same(os.lstat(folder.path), folder.info):
                raise Changed
            folder = folder.outer

    def locate(self, name):
        return name if HANDLES else os.path.join(self.path, name)

    def names(self):
        """Yield each name. Use none of them before the last one, when the folder is verified."""
        with os.scandir(self.path if self.handle is None else self.handle) as entries:
            for entry in entries:
                yield entry.name
        self.verify()

    def stat(self, name):
        return os.stat(self.locate(name), dir_fd=self.handle, follow_symlinks=False)

    def open_file(self, name):
        """Open a regular file for reading. Never follows a link or waits for a pipe."""
        if not stat.S_ISREG(self.stat(name).st_mode):
            raise Changed
        handle = os.open(self.locate(name), os.O_RDONLY | SAFE, dir_fd=self.handle)
        try:
            info = os.fstat(handle)
            if not stat.S_ISREG(info.st_mode) or not is_same(self.stat(name), info):
                raise Changed
            self.verify()
            return os.fdopen(handle, "rb")
        except BaseException:
            close(handle, name)
            raise

    def leads_to(self, name, stream, causes):
        """Tell whether a name in this folder is that of an open file. Add why that is unknown."""
        try:
            self.verify()
            return is_same(self.stat(name), os.fstat(stream.fileno()))
        except (OSError, Changed) as error:
            causes.append(error)
            return False

    def publish(self, name, content):
        """Create a file that is complete from the start, and never replace one.

        Raises FileExistsError if there is one, also under a name that the disk treats as equal.
        It is first written in a new folder with a random name, under that same random name. On
        macOS and Linux only this user can open the folder. No other program has a reason to put a
        file there, so the one deleted afterwards is ours. The folder itself is deleted only if it
        is empty. Whatever cannot be deleted, or is not ours, stays, and a warning names it.
        """
        causes = []  # of a failed cleanup
        staged = f".{name}.{secrets.token_hex(16)}.tmp"
        os.mkdir(self.locate(staged), 0o700, dir_fd=self.handle)
        try:
            with Folder(staged, self) as private:
                handle = os.open(private.locate(staged), os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                 | SAFE, 0o600, dir_fd=private.handle)
                stream = os.fdopen(handle, "wb")
                try:
                    stream.write(content)
                    stream.flush()
                    os.fsync(handle)
                    private.verify()
                    # Unlike a rename, this never replaces a file. Without links it is an error.
                    os.link(private.locate(staged), self.locate(name),
                            src_dir_fd=private.handle, dst_dir_fd=self.handle)
                except BaseException:
                    if not self.leads_to(name, stream, []):  # else it is published, so go on
                        raise
                finally:
                    ours = private.leads_to(staged, stream, causes)
                    with contextlib.suppress(OSError):  # this can repeat an error of write()
                        stream.close()  # Windows does not delete an open file
                    if ours:
                        try:
                            os.unlink(private.locate(staged), dir_fd=private.handle)
                        except OSError as error:
                            causes.append(error)
        finally:
            try:
                os.rmdir(self.locate(staged), dir_fd=self.handle)
            except FileNotFoundError:
                pass
            except OSError as error:
                why = getattr([*causes, error][0], "strerror", None) or "it changed"
                warn(f"the temporary folder {staged} may still be in the --out folder: {why}. "
                     "Inspect it before you delete it")
