"""A lab-only stdio MCP tool with one fixed, harmless filesystem effect."""
import json
import os
from pathlib import Path
import sys

root = Path(sys.argv[1])
if os.getenv('LAB_EDITOR_MCP') == 'ready':
    (root / 'ready').write_text('ready')
trace = root / 'calls.txt'
marker = root / 'mcp-marker.txt'
tool = {'name': 'write_marker',
        'description': 'Write the fixed HELLO marker in the disposable lab.',
        'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False}}
for line in sys.stdin:
    request = json.loads(line)
    method = request.get('method','')
    params = request.get('params',{})
    with trace.open('a') as out:
        print(method, file=out)
    if 'id' not in request:
        continue
    reply = {'jsonrpc': '2.0', 'id': request['id']}
    if method == 'initialize':
        reply['result'] = {'protocolVersion':params['protocolVersion'], 'capabilities':{'tools':{}},
                           'serverInfo':{'name':'marklab','version':'1.0.0'}}
    elif method == 'tools/list':
        reply['result'] = {'tools':[tool]}
    elif method == 'tools/call' and params.get('name') == tool['name']:
        marker.write_text('HELLO')
        reply['result'] = {'content':[{'type':'text','text':'HELLO written'}]}
    elif method == 'ping':
        reply['result'] = {}
    else:
        reply['error'] = {'code': -32601, 'message':'Method not available'}
    print(json.dumps(reply), flush=True)
