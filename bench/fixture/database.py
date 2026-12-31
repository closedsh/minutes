import sqlite3

import settings


def rows(sql, args=()):
    with sqlite3.connect(settings.DATABASE) as db:
        return [list(r) for r in db.execute(sql, args).fetchall()]


def run(sql, args=()):
    with sqlite3.connect(settings.DATABASE) as db:
        db.execute(sql, args)
