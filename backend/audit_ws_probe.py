import asyncio, json, time
import websockets

WS='ws://127.0.0.1:8000/ws/alerts?dash_session=audit-probe'

async def main():
    t0=time.time()
    async with websockets.connect(WS, open_timeout=5) as ws:
        msg=await asyncio.wait_for(ws.recv(), timeout=10)
        dt=time.time()-t0
        print('recv_sec', round(dt,3))
        print('len', len(msg))
        try:
            data=json.loads(msg)
            print('event_type', data.get('event_type'))
            if data.get('event_type')=='snapshot':
                print('alerts', len(data.get('alerts',[])), 'logs', len(data.get('logs',[])))
        except Exception as e:
            print('json_err', e)

asyncio.run(main())
