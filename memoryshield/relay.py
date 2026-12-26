"""STDIO relay for a separate MemoryShield process. Does not open the database."""
from http.client import HTTPConnection, HTTPException
import json
import os
from .mcp import serve
from .store import Denied, encode, require


class Relay:
    def __init__(self, port, token):
        require(1 <= port <= 65535 and len(token) == 64 and token.isalnum() and token.isascii())
        self.port = port
        self.token = token

    def _call(self, name, **arguments):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("POST","/tools",encode(dict(name=name,arguments=arguments)).encode(),
                         {"Content-Type":"application/json","Authorization":"Bearer "+self.token})
            response = conn.getresponse()
            if response.status == 409 and json.loads(response.read()).get("error") == "STALE_CURSOR":
                raise Denied("STALE_CURSOR")
            require(response.status==200, "TOOL_REJECTED")
            return json.loads(response.read().decode("utf8"))
        except (OSError, HTTPException, json.JSONDecodeError) as exc:
            raise Denied("TOOL_OFFLINE") from exc
        finally:
            conn.close()

    def status(self):
        return {"frozen": not self._call("get_status")["available"]}

    def propose(self,key,content,kind,*,request=None):
        extra={} if request is None else {"request_id":request}
        return self._call("propose_memory",key=key,content=content,type=kind,**extra)

    def page(self,query,*,limit=50,cursor=None):
        require(limit==50)
        return self._call("recall",query=query,**({} if cursor is None else {"cursor":cursor}))

    def recall(self,query,*,limit):
        return self.page(query,limit=limit)


if __name__=="__main__":
    serve(Relay(int(os.environ["MEMORYSHIELD_PORT"]),os.environ.pop("MEMORYSHIELD_TOOL_TOKEN")))
