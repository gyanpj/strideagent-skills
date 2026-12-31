#!/usr/bin/env python3
"""StrideAgent checker script. Exit 0: passed, 1: failed or stopped, 2: wrong use, 3: old Python."""
# This file must also parse on older versions, so that they reach the message: no f-strings here.
import sys

if sys.version_info < (3, 9):  # noqa: UP036
    sys.stderr.write("StrideAgent needs Python 3.9 or later. Nothing was done.\n")
    sys.exit(3)
sys.dont_write_bytecode = True  # leave no __pycache__ in the installed skill

import argparse  # noqa: E402
import contextlib  # noqa: E402

import check  # noqa: E402
import checklist  # noqa: E402
import entries  # noqa: E402
import nextgroup  # noqa: E402
import questions  # noqa: E402
import report  # noqa: E402
import review  # noqa: E402
import scan  # noqa: E402
import usage  # noqa: E402
from redact import cause, shown  # noqa: E402
from safefiles import Stop, say, warn  # noqa: E402

# Each has NAME, HELP, add_options, and run.
COMMANDS = [scan, questions, entries, checklist, nextgroup, check, review, usage,
            report]


class Parser(argparse.ArgumentParser):
    def error(self, message):  # the message can repeat what the user typed
        with contextlib.suppress(OSError, ValueError):
            self.print_usage(sys.stderr)
        raise Stop(shown(message), 2)


def main():
    parser = Parser(description="StrideAgent checker script", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", metavar="COMMAND", required=True)
    for module in COMMANDS:
        command = commands.add_parser(module.NAME, help=module.HELP, allow_abbrev=False)
        module.add_options(command)
        command.set_defaults(run=module.run)
    try:
        options = parser.parse_args()
        result = options.run(options)
        try:
            print(result, flush=True)
        except OSError as error:  # the command has done its work, so this is not a failure
            warn("the command finished, but its result could not be printed: " + cause(error))
            sys.stdout = None  # else Python tries again at the end, and changes the exit code
        return 0
    except Stop as stop:
        message, code = str(stop), stop.code
    except KeyboardInterrupt:
        message, code = "interrupted", 1
    except Exception as error:  # only its type is shown, because its text could contain a secret
        message, code = "unexpected " + type(error).__name__, 1
        if isinstance(error, OSError):  # the words of the system name no file
            message += ": " + cause(error)
    say(message)
    return code


if __name__ == "__main__":
    sys.exit(main())
