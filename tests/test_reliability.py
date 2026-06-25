from arqp.reliability import ReceiveWindow


def test_receive_window_missing_detection():
    w = ReceiveWindow()
    assert w.mark_received(1) == []
    assert w.mark_received(3) == [2]
    assert w.mark_received(2) == []
