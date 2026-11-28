"""Optional free, loopback-only renderer for synthetic response text."""
import asyncio
import ipaddress
import json
from urllib.parse import urlsplit

import httpx
from pydantic import Field
from .contracts import Contract, Name


class Rendered(Contract):
    asset: Name
    text: str = Field(min_length=1,max_length=1024)


async def render(config,asset,text):
    fallback=text.encode()
    if not config:
        return fallback,"disabled"
    try:
        url=urlsplit(config["url"])
        if not ipaddress.ip_address(url.hostname).is_loopback or url.scheme!="http" or url.username or url.password:
            raise ValueError("Renderer must be local")
        if config.get("cost_ceiling",0)!=0 or config.get("price_per_token",0)!=0:
            raise ValueError("Only free local inference is supported")
        timeout=min(1,max(.05,float(config.get("deadline_ms",250))/1000))
        byte_limit = 8192
        if "adapter_budget" in config:
            budget = config["adapter_budget"]
            size, deadline = budget["bytes"], budget["deadline_ms"]
            if type(size) is not int or type(deadline) is not int or min(size, deadline) < 1:
                raise ValueError("Invalid adapter budget")
            byte_limit = min(byte_limit, size)
            timeout = min(timeout, deadline / 1000)
        async with asyncio.timeout(timeout), httpx.AsyncClient(trust_env=False,timeout=timeout) as client:
            async with client.stream("POST",config["url"],json={"asset":asset,"synthetic_text":text[:1024],
                    "max_output_tokens":64,"cost_ceiling":0}) as response:
                response.raise_for_status()
                buf=bytearray()
                async for part in response.aiter_bytes(chunk_size=2048):
                    buf.extend(part)
                    if len(buf)>byte_limit:
                        raise ValueError("Oversized render result")
        reply=Rendered.model_validate_json(bytes(buf))
        if reply.asset!=asset:
            raise ValueError("Invalid object reference")
        return reply.text.encode(),"rendered"
    except (ValueError,KeyError,TypeError,httpx.HTTPError,TimeoutError):
        return fallback,"fallback"

