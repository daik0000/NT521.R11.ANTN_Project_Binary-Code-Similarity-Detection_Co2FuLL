"""Signatures of control-flow flattening; every file here is loaded automatically.

A file defines SIGNATURES, a list of objects with `name`, `tool` and any of

  scan(insns) -> int, scan_min       detection, on linear code: strength of the evidence;
                                     the binary is flagged from scan_min on
  detect(blocks) -> int              detection, on the CFG of a function: 0 = not flattened.
                                     Only called when no scan() has flagged the binary,
                                     because building every CFG is slow
  recognize(blocks) -> FlatteningModel | None
                                     removal: where the dispatcher, the state and the back
                                     edges are. Return None when the function is not
                                     flattened this way; raise NotFlattened("why") when it
                                     looks like it but something is missing

blocks is {address: graph.Block}. A signature without recognize() only makes detect.py
report the binary; one without scan() and detect() only removes.

Finding the real successors and patching the jumps is shared (resolver.py, patcher.py).
recognize() is tried in file-name order and the first model wins. What the shared
resolver understands today: a state in a stack slot, written as a constant or chosen
between two constants by a cmov.
"""
