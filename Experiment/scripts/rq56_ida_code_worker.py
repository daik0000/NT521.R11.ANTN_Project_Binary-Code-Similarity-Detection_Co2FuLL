"""Runs inside IDA, started by rq56_ida_code.py: decompile the functions listed in $RQ56_CODE_JOB with Co2FuLL's own
get_pseudo (IDA_scripts/IDA_code/IDA_code.py, unchanged). Every result is written at once, after a "start" line, so
the driver knows which function was running if IDA dies."""
import json
import os
import sys
import traceback

import ida_pro


def main():
    with open(os.environ["RQ56_CODE_JOB"]) as f:
        job = json.load(f)
    sys.path.insert(0, job["ida_code_dir"])
    from IDA_code import get_pseudo
    with open(job["out"], "a") as out:
        def emit(rec):
            out.write(json.dumps(rec) + "\n")
            out.flush()
        for ea in job["eas"]:
            emit({"start": ea})
            error = None
            try:
                code, seconds = get_pseudo(int(ea, 16))
            except Exception as e:  # get_pseudo itself only catches DecompilationFailure
                code, seconds = "", 0.0
                # decompile() returned None: an extern function, which has no code. Not worth reporting.
                if "'NoneType' object has no attribute 'get_pseudocode'" not in str(e):
                    error = repr(e)
            emit({"ea": ea, "pseudo_code": code, "pseudo_time": seconds, "error": error})
        emit({"done": True})


try:
    main()
except BaseException:
    traceback.print_exc()  # goes to the IDA log
    ida_pro.qexit(1)
ida_pro.qexit(0)
