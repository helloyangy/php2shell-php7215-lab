"""Render the local Apache config and prepare htdocs/php.ini for the PHP 7.2.15 replica."""
from __future__ import annotations

import argparse
import os
import re
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(HERE, "apache_2466.conf.template")
CONF = os.path.join(HERE, "tmp_apache_2466.conf")

PHP_INI_VALUES = {
    "session.use_strict_mode": "0",
    "memory_limit": "128M",
    "post_max_size": "8M",
    "upload_max_filesize": "2M",
    "max_input_vars": "1000",
    "session.name": "PHPSESSID",
    "session.sid_length": "26",
    "session.upload_progress.enabled": "1",
    "session.sid_bits_per_character": "5",
    "session.save_path": "",
}

HTACCESS = (
    "php_value output_buffering 0\n"
    "php_flag implicit_flush 1\n"
    "php_value memory_limit 128M\n"
)
TEST_PHP = "<?php phpinfo(); ?>\n"
BLANK_PHP = '<?php echo "ok"; ?>\n'


def set_ini(path, values):
    with open(path, "r", encoding="latin1") as handle:
        lines = handle.read().splitlines()
    out = []
    seen = set()
    keys = set(values)
    for line in lines:
        match = re.match(r"\s*([A-Za-z0-9_.]+)\s*=", line)
        if match and match.group(1) in keys:
            key = match.group(1)
            if key in seen:
                continue
            out.append("%s = %s" % (key, values[key]))
            seen.add(key)
        else:
            out.append(line)
    for key, value in values.items():
        if key not in seen:
            out.append("%s = %s" % (key, value))
    with open(path, "w", encoding="latin1", newline="\n") as handle:
        handle.write("\n".join(out) + "\n")


def write_if_missing(path, content):
    if os.path.exists(path):
        print("KEEP", path)
        return
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    print("WROTE", path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--replica",
        default=os.environ.get(
            "PHP2SHELL_REPLICA",
            os.path.join(os.path.expanduser("~"), "Desktop", "php2shell-replica"),
        ),
    )
    parser.add_argument("--force-htaccess", action="store_true")
    parser.add_argument("--no-php-ini", action="store_true")
    args = parser.parse_args()

    replica = os.path.abspath(args.replica)
    apache = os.path.join(replica, "Apache24-2466", "Apache24")
    php = os.path.join(replica, "php-7.2.15-win32-vc15-x86")
    htdocs = os.path.join(replica, "htdocs")
    for path in (apache, php, htdocs):
        if not os.path.isdir(path):
            raise SystemExit("missing directory: " + path)

    with open(TEMPLATE, "r", encoding="utf-8") as handle:
        conf = handle.read()
    for key, value in (
        ("@APACHE@", apache.replace("\\", "/")),
        ("@PHP@", php.replace("\\", "/")),
        ("@HTDOCS@", htdocs.replace("\\", "/")),
    ):
        conf = conf.replace(key, value)
    with open(CONF, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(conf)
    print("WROTE", CONF)

    htaccess = os.path.join(htdocs, ".htaccess")
    if args.force_htaccess or not os.path.exists(htaccess):
        with open(htaccess, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(HTACCESS)
        print("WROTE", htaccess)
    else:
        print("KEEP", htaccess)
    write_if_missing(os.path.join(htdocs, "test.php"), TEST_PHP)
    write_if_missing(os.path.join(htdocs, "blank.php"), BLANK_PHP)

    if not args.no_php_ini:
        php_ini = os.path.join(php, "php.ini")
        if not os.path.exists(php_ini):
            shutil.copyfile(os.path.join(php, "php.ini-development"), php_ini)
            print("WROTE", php_ini)
        set_ini(php_ini, PHP_INI_VALUES)
        print("UPDATED", php_ini)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
