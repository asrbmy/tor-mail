"""list_chats must not run more queries when there are more chats."""
from sqlalchemy import event, select

from app.models import User
from app.services import chat as chat_svc
from tests.test_chat import P, group, say


def count_queries(app, username):
    n = []
    engine = app.state.session_factory.kw["bind"]

    def hook(*_a, **_k):
        n.append(1)

    event.listen(engine, "before_cursor_execute", hook)
    try:
        with app.state.session_factory() as db:
            user = db.scalar(select(User).where(User.username == username))
            n.clear()
            items = chat_svc.list_chats(db, user)
    finally:
        event.remove(engine, "before_cursor_execute", hook)
    return len(n), items


def test_list_chats_query_count_is_constant_and_previews_are_the_newest_visible(app):
    a, b = P(app, "alice"), P(app, "bobby")
    g = group(a, ["bobby"], "one")
    say(a, g, "first")
    last = say(a, g, "second").json()
    few, items = count_queries(app, "alice")
    assert len(items) == 1 and items[0]["last_message"]["seq"] == last["seq"]
    for i in range(12):
        gi = group(a, ["bobby"], f"g{i}")
        say(a, gi, f"m{i}")
    many, items = count_queries(app, "alice")
    assert len(items) == 13
    assert many == few, (few, many)
    # every chat shows its own newest message
    by_title = {i["id"]: i for i in items}
    assert all(i["last_message"] is not None and "CIPHERTEXT" not in str(i["last_message"].get("sender", "")) for i in by_title.values())
    assert len({i["last_message"]["id"] for i in items}) == 13
