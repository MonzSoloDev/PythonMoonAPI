import sys
from pathlib import Path

# Tambahkan root proyek ke sys.path
sys.path.insert(0, str(Path(__file__).parent.parent.resolve()))
from src.core.lib_errors import TalkAPIError, ErrorMoonAPI
from src.core.schema import schema_checker
from src.core.config import get_config
# ============================= TESTING SCHEMA =============================
def _testing_schema(a:int,b:int) -> int:
    return 1+a+b
# model = schema_checker(_testing_schema)
# print(model)
# ============================= TESTING CONFIG =============================

print(get_config)
# ============================= TESTING LIB ERROR =============================
# TALK API ERROR [x]
# MAIN API ERROR [x]
# 

def test_main_API_err():
    raise ErrorMoonAPI()

def test_talk_API_err():
    raise TalkAPIError("UNABLE TO CONNECT")

# CALLER
# test_main_API_err()
# test_talk_API_err()
