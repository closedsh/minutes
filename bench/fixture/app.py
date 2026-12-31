from flask import Flask, request, session, send_file

import files
import net
import reports
import store
import tools
import accounts

app = Flask(__name__)
app.config.from_object("settings")


def current_user():
    return session["user_id"]


@app.route("/search")
def search():
    return {"rows": store.find_products(request.args["q"])}


@app.route("/category")
def category():
    return {"rows": store.by_category(request.args["name"])}


@app.route("/invoice/<int:invoice_id>")
def invoice(invoice_id):
    current_user()
    return store.invoice(invoice_id)


@app.route("/order/<int:order_id>")
def order(order_id):
    return store.order_for(order_id, current_user())


@app.route("/download")
def download():
    return send_file(files.attachment(request.args["name"]))


@app.route("/avatar")
def avatar():
    return send_file(files.avatar(request.args["name"]))


@app.route("/preview")
def preview():
    return net.preview(request.args["url"])


@app.route("/status")
def status():
    return net.partner_status(request.args["partner"])


@app.route("/ping")
def ping():
    return tools.ping(request.args["host"])


@app.route("/lookup")
def lookup():
    return tools.lookup(request.args["host"])


@app.route("/report")
def report():
    return reports.build(request.args, current_user())


@app.route("/login", methods=["POST"])
def login():
    return accounts.login(request.form["email"], request.form["password"])


@app.route("/import", methods=["POST"])
def restore():
    return accounts.restore(request.get_data())


@app.route("/profile", methods=["POST"])
def profile():
    return accounts.update_profile(current_user(), request.form.to_dict())
