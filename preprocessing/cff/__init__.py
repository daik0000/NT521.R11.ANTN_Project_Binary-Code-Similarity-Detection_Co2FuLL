"""Control-flow flattening: recognizers in cff/signatures/, everything else shared.

  graph.py       CFG of a function, operand helpers
  signatures/    one file per kind: detection, and CFG -> FlatteningModel (model.py)
  resolver.py    model + back edge -> real successor(s), by emulating the dispatcher
  patcher.py     successor(s) -> bytes
  engine.py      runs the steps on one function

See cff/signatures/__init__.py for how to add one.
"""
