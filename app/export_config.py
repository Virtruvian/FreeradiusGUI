from main import db, render_clients
with db() as c:
    print(render_clients(c.execute('SELECT * FROM clients ORDER BY name'), masked=False), end='')
