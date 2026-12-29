import inspect
from typing import Any,Callable
from pydantic import BaseModel, ConfigDict, create_model
from .lib_errors import SchemaErr


def schema_checker(fn:Callable[...,Any],with_logs:bool=True) -> type[BaseModel]:
    try:
        sig = inspect.signature(fn, eval_str=True)
    except (NameError, SyntaxError, AttributeError):
        raise SchemaErr(f"FUNCTION {fn.__name__}: parameter tidak terbaca oleh sistem, di cocokin dulu kocak. real error nya tuh (NameError, SyntaxError, AttributeError)")

    fields:dict[str, Any] = {}
    for name_var, param in sig.parameters.items():
        if param.kind not in (param.POSITIONAL_OR_KEYWORD, param.KEYWORD_ONLY):
            raise SchemaErr(f"FUNCTION {fn.__name__}: parameter '{name_var}' kagak didukung ama program.")
        if param.kind is param.POSITIONAL_ONLY:
            raise SchemaErr(f"FUNCTION {fn.__name__}: parameter '{name_var}' posisinya di benerin dulu.")
        if name_var.startswith("_"):
            raise SchemaErr(f"FUNCTION {fn.__name__}: {name_var} jangan di _{name_var} lah kocak.")
        if param.annotation is param.empty:
            raise SchemaErr(f"{fn.__name__}: '{name_var}' Kagak ada type hint bree, kasih dulu lah kocak.")

        fields[name_var] = (param.annotation, ... if param.default is param.empty else param.default)
        model = create_model(f"{fn.__name__}Input",__config__=ConfigDict(extra="forbid", validate_default=True),**fields,)
        if with_logs:
            print(f"FUNCTION '{fn.__name__}' CHECKED [+]")
        return model
