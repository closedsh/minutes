import requests

import checks


def preview(url):
    if not checks.is_web_address(url):
        return {"error": "not a web address"}
    page = requests.get(url, timeout=5)
    return {"body": page.text[:2000]}


def partner_status(partner):
    address = checks.partner_url(partner)
    return {"body": requests.get(address, timeout=5).text}
