import os

SECRET_KEY = "f3b9c1d27a6e48d0b5c3a9e1"
DATABASE = os.environ.get("DATABASE", "shop.db")
UPLOADS = os.environ.get("UPLOADS", "/srv/uploads")
DEBUG = False
