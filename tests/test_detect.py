import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from detect import detect, parse


def line(second, text, minute=0):
    return f"Mar 30 15:{minute:02d}:{second:02d} server sshd[1]: {text}"


def fail(second, user="bob", minute=0):
    return line(second, f"Failed password for {user} from 203.0.113.5 port 22 ssh2", minute)


def ok(second, minute=0):
    return line(second, "Accepted password for bob from 203.0.113.5 port 22 ssh2", minute)


def severities(lines):
    return [a["severity"] for a in detect(parse(lines, 2017))]


def test_login_after_many_failures_is_critical():
    assert severities([fail(s) for s in range(10)] + [ok(11)]) == ["MEDIUM", "CRITICAL"]


def test_a_few_typos_do_not_raise_an_alert():
    assert severities([fail(1), fail(2), ok(3)]) == []


def test_repeated_lines_are_counted_in_full():
    repeated = line(5, "message repeated 9 times: [ Failed password for bob from 203.0.113.5 port 22 ssh2]")
    assert severities([fail(1), repeated]) == ["MEDIUM"]


def test_old_failures_drop_out_of_the_window():
    assert severities([fail(s) for s in range(9)] + [fail(0, minute=30)]) == []


def test_one_attack_raises_one_alert():
    assert severities([fail(s) for s in range(50)]) == ["MEDIUM"]


def test_trick_username_cannot_fake_the_address():
    event = parse([fail(1, user="invalid user x from 198.51.100.1 port 9")], 2017)[0]
    assert event["ip"] == "203.0.113.5"
