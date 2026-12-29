import os
import sys
import asyncio
import time
import json
import logging
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel
from dotenv import load_dotenv

from db import Database
from connectors import DnsConnector, WebSearchConnector, UsernameCheckerConnector, DataExtractorConnector

load_dotenv()

app = FastAPI(title="OSINT Mobile Platform")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

db = Database()

# Connectors Registry
CONNECTORS = {
    "dns": DnsConnector(),
    "web_search": WebSearchConnector(),
    "username": UsernameCheckerConnector(),
    "extractor": DataExtractorConnector()
}

class CaseCreate(BaseModel):
    name: str

class SearchRequest(BaseModel):
    query: str
    connectors: list = ["dns", "web_search"]

@app.get("/", response_class=HTMLResponse)
async def read_root():
    with open("templates/index.html", "r", encoding="utf-8") as f:
        return f.read()

@app.post("/api/cases", tags=["Cases"])
def create_case(case: CaseCreate):
    case_id = db.add_case(case.name)
    return {"id": case_id, "message": "Case created"}

@app.post("/api/cases/{case_id}/search", tags=["Search"])
async def run_search(case_id: int, req: SearchRequest):
    async def event_generator():
        yield f"data: {{\"status\": \"starting\", \"message\": \"Iniciando busca...\"}}\n\n"
        
        results = []
        for conn_name in req.connectors:
            connector = CONNECTORS.get(conn_name)
            if connector:
                yield f"data: {{\"status\": \"running\", \"connector\": \"{conn_name}\"}}\n\n"
                res = await connector.execute(req.query, {})
                results.extend(res)
                
                # Simulate DB update for visualization
                for r in res:
                    val = r.get('value', req.query)
                    nid = hashlib.md5(val.encode()).hexdigest()[:8]
                    db.upsert_node(nid, r.get('type', 'entity'), val, case_id, r)
                    db.add_edge(hashlib.md5(req.query.encode()).hexdigest()[:8], nid, f"found_by_{conn_name}", r.get('confidence', 0.5), case_id)
                
                yield f"data: {{\"status\": \"done\", \"connector\": \"{conn_name}\", \"count\": {len(res)}}}\n\n"
                await asyncio.sleep(0.5) # Small delay for UX
                
        yield f"data: {{\"status\": \"complete\", \"total_results\": {len(results)}}}\n\n"

    return StreamingResponse(event_generator(), media_type="text/event-stream")

@app.get("/api/cases/{case_id}/graph", tags=["Visualization"])
def get_graph(case_id: int):
    return db.get_graph_data(case_id)

if __name__ == "__main__":
    import uvicorn
    # Host 0.0.0.0 allows access from PC browser while running on Termux
    uvicorn.run(app, host="0.0.0.0", port=8000)
