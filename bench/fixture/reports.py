import database

COLUMNS = {"date": "created_at", "total": "total", "name": "customer"}
DIRECTIONS = {"up": "ASC", "down": "DESC"}


def build(args, user_id):
    column = COLUMNS.get(args.get("sort"), "created_at")
    direction = DIRECTIONS.get(args.get("direction"), "ASC")
    region = args.get("region", "")
    title = args.get("title", "Report")
    return assemble(user_id, column, direction, region, title)


def section_1(rows):
    total = 0
    for row in rows:
        total += row[1] or 0
    return {"section": 1, "total": total, "count": len(rows)}


def section_2(rows):
    total = 0
    for row in rows:
        total += row[2] or 0
    return {"section": 2, "total": total, "count": len(rows)}


def section_3(rows):
    total = 0
    for row in rows:
        total += row[0] or 0
    return {"section": 3, "total": total, "count": len(rows)}


def section_4(rows):
    total = 0
    for row in rows:
        total += row[1] or 0
    return {"section": 4, "total": total, "count": len(rows)}


def section_5(rows):
    total = 0
    for row in rows:
        total += row[2] or 0
    return {"section": 5, "total": total, "count": len(rows)}


def section_6(rows):
    total = 0
    for row in rows:
        total += row[0] or 0
    return {"section": 6, "total": total, "count": len(rows)}


def section_7(rows):
    total = 0
    for row in rows:
        total += row[1] or 0
    return {"section": 7, "total": total, "count": len(rows)}


def assemble(user_id, column, direction, region, title):
    ordered = database.rows("SELECT total, customer FROM sales WHERE owner = ? ORDER BY " + column + " " + direction, (user_id,))
    local = database.rows("SELECT total, customer FROM sales WHERE region = '" + region + "'")
    heading = "<h1>" + title + "</h1>"
    return heading + str(len(ordered) + len(local))
