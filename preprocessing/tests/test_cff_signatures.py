"""cff/: the recognizer interface. Behaviour of the OLLVM recognizer: tests/test_cff.py."""
import textwrap

import pytest

from binutil import capstone_for, load_binary
from cff import engine
from cff.graph import build_cfg
from cff.model import BackEdge, FlatteningModel, Successor
from cff.patcher import encode
from cff.signatures.ollvm_stack import OllvmStack
from conftest import FLATTENED_FUNCS, sample


def _blocks(name, func):
    info = load_binary(sample(name))
    start, size = info.functions[func]
    return build_cfg(capstone_for(info), info, start, start + size)


@pytest.mark.parametrize("func", sorted(FLATTENED_FUNCS))
def test_ollvm_model(func):
    blocks = _blocks("test_ollvm", func)
    m = OllvmStack.recognize(blocks)
    assert m.signature == "ollvm_stack"
    assert {m.loop_entry, m.loop_end} <= m.dispatcher < set(blocks)
    assert len(m.back_edges) >= 3
    for e in m.back_edges:
        assert e.block not in m.dispatcher and e.region_end == blocks[e.block].end


def test_clean_functions_have_no_model():
    info = load_binary(sample("test_clean_O0"))
    for func in FLATTENED_FUNCS & set(info.functions):
        assert engine.recognize(_blocks("test_clean_O0", func)) == (None, None)


def test_new_recognizer_file_is_enough(tmp_path, monkeypatch):
    """A file that only returns a FlatteningModel is tried first (file-name order)."""
    from cff import signatures as pkg
    (tmp_path / "aa_mine.py").write_text(textwrap.dedent('''
        from dataclasses import replace
        from cff.signatures.ollvm_stack import OllvmStack
        class Mine:
            name, tool = "mine", "mytool"
            def recognize(self, blocks):
                m = OllvmStack.recognize(blocks)
                return m and replace(m, signature=self.name)
        SIGNATURES = [Mine()]
    '''))
    monkeypatch.setattr(pkg, "__path__", [*pkg.__path__, str(tmp_path)])
    engine.signatures.cache_clear()
    try:
        assert [s.name for s in engine.signatures()][:2] == ["mine", "ollvm_stack"]
        assert engine.recognize(_blocks("test_ollvm", "classify"))[0].signature == "mine"
    finally:
        engine.signatures.cache_clear()


def test_reason_does_not_stop_the_next_recognizer(monkeypatch):
    class Refuses:
        def recognize(self, blocks):
            raise engine.NotFlattened("why")

    blocks = _blocks("test_ollvm", "classify")
    monkeypatch.setattr(engine, "signatures", lambda: (Refuses(), OllvmStack()))
    assert engine.recognize(blocks)[0].signature == "ollvm_stack"
    monkeypatch.setattr(engine, "signatures", lambda: (Refuses(),))
    assert engine.recognize(blocks) == (None, "why")


def test_encode_fits_or_refuses():
    edge = BackEdge(0x1000, [], 0x1010)
    assert encode(Successor(0x1008, [], 0x1100), edge) == \
        (0x1008, b"\xE9" + (0x1100 - 0x100D).to_bytes(4, "little") + b"\x90" * 3)
    va, code = encode(Successor(0x1002, [], 0x1100, "ne", 0x1200), edge)
    assert (va, len(code), code[:2], code[6:7]) == (0x1002, 14, b"\x0F\x85", b"\xE9")
    assert encode(Successor(0x1008, [], 0x1100, "ne", 0x1200), edge) is None    # 11 > 8 bytes


def test_model_is_tool_independent():
    assert set(FlatteningModel.__dataclass_fields__) == \
        {"signature", "state", "dispatcher", "loop_entry", "loop_end", "back_edges"}
