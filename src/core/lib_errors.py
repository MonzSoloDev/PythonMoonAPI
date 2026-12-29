from pathlib import Path
import inspect
from xml.parsers.expat import error

class ErrorMoonAPI(Exception):
    # DEFAULT ERROR MSG 
    def_msg_err = "ERRROR TIDAK DEKATAHUI OLEH DEVELOPER MOON API"
    def __init__(self, err_msg:str=def_msg_err):
        frame = inspect.currentframe()
        caller = frame.f_back.f_back if frame and frame.f_back else None
        if caller is not None:
            mod_fl, ln_msg = Path(caller.f_code.co_filename).name, caller.f_lineno
        del frame, caller

        self.err_msg = err_msg or self.def_msg_err
        self.msg_format = f"\n[ERROR MOON API LIB]\nmessage: {err_msg}\nline on program: {ln_msg}\nfile error path: {Path(mod_fl)}"
        super().__init__ (self.msg_format)

class TalkAPIError(ErrorMoonAPI):
    def_msg_err = "TIDAK BISA TALK KE API"


class SchemaErr(ErrorMoonAPI):
    def_msg_err = "IDK."

class ConfigError(ErrorMoonAPI):
    def_msg_err = "ERROR CONFIG, GTW KENAPA."