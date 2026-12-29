import sqlite3
import json
import hashlib
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
import aiosqlite

# Schema simplificado mas robusto para casos de uso OSINT
SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    status TEXT DEFAULT 'active'
);

CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY, -- hash do valor ou ID único
    type TEXT NOT NULL, -- person, email, domain, ip, phone
    value TEXT NOT NULL,
    case_id INTEGER,
    raw_data TEXT, -- JSON serializado
    first_seen TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(case_id) REFERENCES cases(id)
);

CREATE TABLE IF NOT EXISTS edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_node_id TEXT,
    target_node_id TEXT,
    relation_type TEXT, -- knows, owns, registered_to
    confidence_score REAL DEFAULT 0.5,
    evidence_id TEXT,
    case_id INTEGER,
    FOREIGN KEY(source_node_id) REFERENCES nodes(id),
    FOREIGN KEY(target_node_id) REFERENCES nodes(id),
    FOREIGN KEY(case_id) REFERENCES cases(id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER,
    action TEXT,
    details TEXT,
    timestamp_utc TEXT DEFAULT CURRENT_TIMESTAMP
);
"""

class Database:
    def __init__(self, db_path="osint.db"):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self._init_db()

    def _init_db(self):
        with self.conn:
            self.conn.executescript(SCHEMA)

    def add_case(self, name: str) -> int:
        cursor = self.conn.cursor()
        cursor.execute("INSERT INTO cases (name) VALUES (?)", (name,))
        return cursor.lastrowid

    def upsert_node(self, node_id: str, node_type: str, value: str, case_id: int, raw_data: dict = None):
        if raw_data is None:
            raw_data = {}
        data_json = json.dumps(raw_data)
        self.conn.execute("""
            INSERT OR IGNORE INTO nodes (id, type, value, case_id, raw_data) 
            VALUES (?, ?, ?, ?, ?)
        """, (node_id, node_type, value, case_id, data_json))
        
        # Update existing node if new data arrives
        self.conn.execute("""
            UPDATE nodes SET raw_data = COALESCE(raw_data, '') || ',' || ?
            WHERE id = ?
        """, (data_json, node_id))

    def add_edge(self, source: str, target: str, relation: str, confidence: float, case_id: int, evidence_id: str = None):
        self.conn.execute("""
            INSERT INTO edges (source_node_id, target_node_id, relation_type, confidence_score, evidence_id, case_id)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (source, target, relation, confidence, evidence_id, case_id))

    def get_graph_data(self, case_id: int) -> Dict:
        nodes = self.conn.execute("SELECT * FROM nodes WHERE case_id = ?", (case_id,)).fetchall()
        edges = self.conn.execute("SELECT * FROM edges WHERE case_id = ?", (case_id,)).fetchall()
        
        graph_nodes = []
        for n in nodes:
            graph_nodes.append({
                "data": {"id": n[0], "label": n[2], "type": n[1]}
            })
            
        graph_edges = []
        for e in edges:
            graph_edges.append({
                "data": {"id": f"{e[0]}_{e[1]}", "source": e[0], "target": e[1], "label": e[2]}
            })
            
        return {"nodes": graph_nodes, "edges": graph_edges}

    def save_artifact(self, case_id: int, filename: str, content: bytes) -> str:
        sha256 = hashlib.sha256(content).hexdigest()
        filepath = f"artifacts/{sha256}_{filename}"
        import os
        os.makedirs("artifacts", exist_ok=True)
        with open(filepath, "wb") as f:
            f.write(content)
        
        self.conn.execute("""
            INSERT INTO audit_log (case_id, action, details) VALUES (?, ?, ?)
        """, (case_id, "artifact_created", f"{filename} [{sha256}]"))
        
        return sha256
