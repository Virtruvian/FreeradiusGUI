from main import db
from local_users import render_users
with db() as c:
    print(render_users(c.execute('SELECT * FROM local_users ORDER BY username'), masked=False), end='')
