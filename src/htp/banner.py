"""HACK THE PLANET OS terminal banner: operator ASCII art + block-letter title.

The raw art is stored verbatim (trailing whitespace stripped) and rendered either
at full fidelity (``--full``) or auto-fit to the terminal width by uniform
column/row sampling. ``--plain`` disables ANSI color so the output stays
copy/paste and log friendly. The banner is never emitted on ``--json`` paths.
"""

from __future__ import annotations

import os
import shutil

import click
from rich.console import Console
from rich.text import Text

from htp import __version__

TITLE = "HACK THE PLANET OS"

# Verbatim operator art (do not reformat; trailing whitespace intentionally stripped).
RAW_ART = r"""
                                                                                                                                                                                            ...
                                      /..:::.:-:......  .::               .::::..                         ..::.....\.                       .......                                      ...........
                                     //.\-: ..::.:::  .:.         .        .:::::.           .....       ..:--+++++-:                    .........-::.            ...      .......      .:-+***+---::..   ./:
                                   ////1`:-.::..::.             .:-:...      ..:-:.       ....::..        .::--+**+-:                   ://.*00..+++-:.          .:::..............::::::-+*00**++---::..../*
                                 /.//11/++*++. :-:           .:-:.  ....        .:::........::...         ..::-++++-.                  ::+00111110*+-:..        .:-+-.....//11111\\---::-+*00000*++---::::-**
                                //0**00//....  :.:    .......::..  .::..         ..::::........             ..:-++-:                   :-*011111100*+::.        :-+++*000001111111`+-----+**...*++----::::-\*
                               //0-.*..// .          .    :::.........            .::::::...                  .:--:.                   :-*011111100+-::..      .::-+-............./.:::::.........::::.......
                              //1`:.::./             .  :--::..............:....   ..::::.                     .::.                   .:-...........::........ ....................
                             //10/:::..              ..--..:....     .:::::......   .....                    ..::::::::............................
                            //11/::-...             ........:::.  .::::..::::-...\   ......   ...:::::::::..::::::::::...
                           //10++-:...                     ::...::  ...:::--+***.\\\............::::::....
                           /*++--:.                       ... .:.. ...::-++*000001\\:....
                          `-----:..                       ... .:..:..:+++*000000000*\....\
                          :----:...                    . .:...:.:--::/***000000000000***.\\
                         .:::::                        ..::..:::-+:-/*0000000000000000*00``
                   ......:::...                      . ..:+---++**-+000000000000000000*+++`
           ............  .::::.          .  .::..:.::::-:******000+*000000000000000000*+--:
    ............         .:-:.           ...:::---:-:-*-:++*++*000*00000000000000000000*--:                                                                                              .
...........              --::.           .:::::---:-::++*++++**0011100000000000000000000+--...                                                                                           .
......                   :::..          ...::::::::-++**000**001111000000000000000000000*+-+0\\                                                                                         ..    .
...                       ::.           ...:::::::-+***0000000000000000000000000000000000*+++*\\                                                                                        ..    ...............
 ..                       ...           .::::.::::-+****000000000000000000000000001100*++**+-+0`                                                          ..  .......         ........ ..:.  :::..:::........
.                        ..:.          ..:::..::---++****000000000000000000011110..+--+***00++*``                                   .                    ...............................:::  :-::::---:::::::
..            ......... ...:.         ........::----++++**000000000000000000110/.::-*11110010++*`                     .     .........::::::::::-----++++++++****************************+:.  :---+++++++++++*
............                .   .....  .......::----+++++***00000000000000011//:.:+0...**0111*-*\         ........::::::::::::----------------:::::.......................................    .        ......
.....                          .......  ......::::---++++***0000000000000111*-:-..: .:-+**0010-+\\..............                                                           .                       ...    ...
                                .    .........::::::--+++**00000000000001100++-+11\..//0000000+*0\`                                                                        .              .     .............
                                      .  ......::::::-+++***0000000000011100*+++++**0111000000**0\\                                                                                       .      ............
                                         .........:::-+-.............*0011100*+++*0011000000000011``                                                                      ..                    .............
                                         ..........::-:..  ........::-\*011000****0000000000000001``                                                                       .                    .............
                                          .........   .:..***-:.  ...::\\000000000000000000000000//                                                                                             .............
                                          .......   .:+**+-.--+\\.....::-+00000000000000000000000``                                                                                             .............
                                  -:       .........:-+-:-:::-+0\:.....::-+*000000000001111000001``                                                                                        .    .............
                                  :..      ......:::::::-+++**00`:.::.::::-++*0000000000111100001``                                                                           .....       ..     ............
                                  ......   ..::::::::::-+**0000*-:::::::::::-+*000000*00011111011`\.                                            .......                       ..............     ............
                                   ....::. ...::::::::--+*******+-::::::....:+*0000000000011111110\......   ....                      :...:::::...........:...                ...............    ............
                                    ...:-:  .....:::::--++++++**+--:-:::..::-*00000000000001111111***+--.......+-:.       .....      .::....::-+**000**++--::.                ...............    ............
                                      .::.   ....::::---+++++***+---:::::::::-*000000000000111111`/...++-+-+*+---::::.\   ......      ..     .:-**00000**++-::                ...............    ............
                                       .:.    ...:::::-----++***++-:::::::.::-+*00000000011111111``  .\\*----+:.... :+-.     ...              .-+*0000000**+-:                ...............     ...........
                                        ...    ...::::::---+**0000*.+--:::-++*000000000**011111110\\   \*+::--:  .:::.:--.                     \\++**00000**-:                ................    ...........
                                         .........:::::::--++*0000000+-----+**00000000/..\001111101``  `++-:-+0\\:.:.  .--             .:       .\\-+******+-.                ................    ...........
                                         ..::::...::::::::--+**00000*+----++***001111//  \\01111001``  ``*00-:+*\\  :...-`            .:-:        .::-+++++-/                  ...............    ...........
                                          .::::....:::::::--++*000000+----++*01111..//.:: ``0111001``  ``0/.-:-*0\./.+*0+`            .---.         ....---.                   ................    ..........
                                            ........:::::::--++*0111*------*11......:::-+-:`011101`/   `+*:.:::-**+00*+.//             ---:             ...                     ...............    ..........
                                                ....:::::::---+**010*--------..::::::::-++-`011101`/   `*+-:--::---*//..               :--:.                                                 ..    ..........
                                           .     .....::::::---+*010*+-++----------::::-**+*00111``   //*+::*-:-*---:. .               .--:.                                                  .    ..........
                                                 ......:::::::--+*000*+*+-------+---:::-**-*00111``   //11*-+---+-+*-.                  :::.                                                  ..    .........
                                                   ......:::::::-+*000**----+----------+*--*00111``  //01/+++:---.:-:                   .:.                                                    .    .........
                                                   ........::::::-+*0000*+-++++--------++:-*00011``  //0/:-*+-*-:-::-.                                                                         ..   .........
                                                  ..........:::::--+00000*+---+++++---++--*000011`` //*0`.++.:+-::..:.                                                                         ..   .........
                                      ..       ................::::-+*000*++--:-+++++++-+*0000011`\//*0/-::..::++:::::                                                                         ..    ........
                                                .................:::-+*000+-----------+++*0000011`\/*+/.::::: .++::..:                                                                         ..    ........
                                                .............::::::::-++*0*---------+++*0000001111+*0`..::::: .-+::. .                                                                         ...   ........
                                                 ..........:::::::::.::-+*0*-----++++**00011111110***+:::...:..`*:..                                                                           ....   .......
                                                   .....:.::::::::::::::-+*0*+++++***000011111110/++*-:++..:.  `+-.               .                                                             ...   .......
                                            ..       .....::::::::::....:-+***+*****000001111111//:::::++-. .  .-:..                                                              .....         ...   .......
                                          ....         ....:::::::::.::::::-++**00**000000000000`.::.::-*`  ...:....              .                                             . ...... ..........   .......
                                        .:.              ..:::::::::::/....+-:-+******00000*****`.:-:::-*` .:+++:                                                           .   . ...... ..........   .......
                                                  .        .::::::::-+*00000..-:-++++******./.:+/:++:::-+++*+-:/                                                            .   ........ ...........   ......
                                                 ...         .::::--+*000001000*+-::-++++.::..:: .+*:.::--+--:.   .                                         ...                  ...................   ......
                             .......:.        .:..             .:--+***00000100**++++++*-.::...  `++--::::-::.                                         .....::::..                .....  ............  ......
                      ...   ...... .:. ....    .            .:-----++***0000000000+-::++..::  . .:::+*--:-.  .                                         .:::::::::::.              .....  ......  ....  ......
                     ..::::.:--:...:-.  ..                   .:-:---+**++.......-+-:.-+-:-+\ /:+**::---:-+:..                                          .:-----------\             .....  ...... .....   .....
                  .     .:...-**---:+-:..           ..     ..:--. ...:++/..... .--:..--..+*--+-++---:.::-+`                                            :---+++++++*+\`                   ... .. .....   .....
                         .:...--:-++::::-..\  ....  ...::.-+--    ..:--:   ..  -+-:::::::-+++-::..-+-:::-+:    ...                                     :-+++++******``                             ...   ....
                         ::::/+-::-:::..-**..\   ..  ./:+--::.. . .++-:  .:: .::...++-:::-:-::.  .-+-::::-::..                                         :+++*****0000``                              ..   ....
               ..        .:-*0**-:---:::::+00\\........*+-::--:..:::::........:   ``*+----:. .:.. `*+::::...                                           -++****000011``                              ..   ....
        .....  .         :-++*/:::+0*-:::.\\00+-//**+**./-::++-...::.:-+-..   ..   :-:--:-+:...   :---:::.                                            .-+**000001111``                               ..   ...
                .       .-....... \...:.:................ ....:-:  ...\.++.    ..:--:::..../  .:-+-:::.                                               :\............//
                          ..                    .....                  ...                       .                                                     ............../
"""

# 5-row block-letter font for the title (only glyphs needed by TITLE).
_FONT: dict[str, tuple[str, ...]] = {
    "H": ("█   █", "█   █", "█████", "█   █", "█   █"),
    "A": (" ███ ", "█   █", "█████", "█   █", "█   █"),
    "C": (" ████", "█    ", "█    ", "█    ", " ████"),
    "K": ("█   █", "█  █ ", "███  ", "█  █ ", "█   █"),
    "T": ("█████", "  █  ", "  █  ", "  █  ", "  █  "),
    "E": ("█████", "█    ", "████ ", "█    ", "█████"),
    "P": ("████ ", "█   █", "████ ", "█    ", "█    "),
    "L": ("█    ", "█    ", "█    ", "█    ", "█████"),
    "N": ("█   █", "██  █", "█ █ █", "█  ██", "█   █"),
    "O": (" ███ ", "█   █", "█   █", "█   █", " ███ "),
    "S": (" ████", "█    ", " ███ ", "    █", "████ "),
    " ": ("  ", "  ", "  ", "  ", "  "),
}

TAGLINE = "Purple Team • AI-Native • Quantum-First PQC • Pop!_OS 24.04 COSMIC"

GOLD = "bold #d4a017"
GOLD_DIM = "#b8860b"
CRT_GREEN = "#39ff14"
CRT_DIM = "#1f8f3a"


def art_lines() -> list[str]:
    """Return the verbatim art lines with leading/trailing blank rows removed."""
    lines = [line.rstrip() for line in RAW_ART.splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


def art_width() -> int:
    """Visible width of the full-fidelity art."""
    return max(len(line) for line in art_lines())


def fit_art(width: int) -> list[str]:
    """Downsample the art to at most ``width`` columns, preserving aspect ratio."""
    lines = art_lines()
    full = art_width()
    if width >= full:
        return lines
    width = max(width, 20)
    step = full / width
    padded = [line.ljust(full) for line in lines]
    rows = max(1, round(len(lines) / step))
    out: list[str] = []
    for r in range(rows):
        src = padded[min(len(padded) - 1, int(r * len(padded) / rows))]
        out.append("".join(src[min(full - 1, int(c * step))] for c in range(width)).rstrip())
    return out


def block_title(text: str = TITLE) -> list[str]:
    """Render ``text`` with the 5-row block font."""
    rows = ["", "", "", "", ""]
    for ch in text.upper():
        glyph = _FONT.get(ch, _FONT[" "])
        for i in range(5):
            rows[i] += glyph[i] + " "
    width = max(len(r) for r in rows)
    return [row.ljust(width) for row in rows]


def render_banner(width: int | None = None, full: bool = False) -> list[str]:
    """Build the plain-text banner lines (art + title + tagline)."""
    if width is None:
        width = shutil.get_terminal_size((120, 40)).columns
    art = art_lines() if full else fit_art(width)
    canvas = max(len(line) for line in art) if full else min(width, art_width())
    title_rows = block_title()
    title_w = max(len(r) for r in title_rows)
    if title_w <= canvas:
        pad = " " * ((canvas - title_w) // 2)
        title = [(pad + r).rstrip() for r in title_rows]
    else:
        plain = f"[ {' '.join(TITLE)} ]"
        title = [plain.center(canvas).rstrip()]
    rule = ("═" * min(canvas, max(title_w, len(TAGLINE)) + 4)).center(canvas).rstrip()
    footer = f"htp-os v{__version__}  ::  {TAGLINE}"
    if len(footer) > canvas:
        footer = f"htp-os v{__version__}"
    return [*art, "", rule, *title, rule, footer.center(canvas).rstrip()]


def _style_char(ch: str) -> str | None:
    if ch in "01":
        return GOLD
    if ch in "*+":
        return GOLD_DIM
    if ch in "/\\`":
        return CRT_GREEN
    if ch in "-:.":
        return CRT_DIM
    return None


def print_banner(
    console: Console | None = None,
    width: int | None = None,
    full: bool = False,
    plain: bool = False,
) -> None:
    """Print the banner, colored unless ``plain`` or NO_COLOR is set."""
    if width is None:
        width = shutil.get_terminal_size((120, 40)).columns
    lines = render_banner(width=width, full=full)
    if plain or os.environ.get("NO_COLOR"):
        click.echo("\n".join(lines))
        return
    console = console or Console(highlight=False, soft_wrap=True)
    n_art = len(art_lines()) if full else len(fit_art(width))
    for idx, line in enumerate(lines):
        text = Text(no_wrap=True)
        if idx < n_art:
            for ch in line:
                text.append(ch, style=_style_char(ch))
        elif "█" in line or line.strip().startswith("["):
            text.append(line, style=GOLD)
        elif "═" in line:
            text.append(line, style=CRT_GREEN)
        else:
            text.append(line, style=CRT_DIM)
        console.print(text, overflow="ignore", crop=False)


@click.command("banner")
@click.version_option(version=__version__, prog_name="htp-banner")
@click.option("--full", is_flag=True, help="Render the art at full ~210-column fidelity.")
@click.option("--width", type=click.IntRange(20, 400), default=None, help="Auto-fit to N columns.")
@click.option("--plain", is_flag=True, help="Disable ANSI colors (also honors NO_COLOR).")
def cli(full: bool, width: int | None, plain: bool) -> None:
    """Show the HACK THE PLANET OS operator banner."""
    print_banner(width=width, full=full, plain=plain)


def main() -> None:
    """Console script entry point (`htp-banner`)."""
    cli()


if __name__ == "__main__":
    main()
