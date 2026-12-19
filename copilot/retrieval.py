"""Two SEPARATE retrieval indexes: policy (clause-chunked) and case-note precedent.

Chunking: policy is split on '## Pn' clause headers, so a rule always travels with its
condition. Retrieval is precision-biased: below `cutoff` we return nothing (a missed
precedent is recoverable by escalation; a wrongly cited one is not).
"""
import os
import re
import sqlite3

import numpy as np

os.environ.setdefault("HF_HUB_OFFLINE", "1")  # use locally cached embedding models only
for _k, _v in (("HF_HUB_DISABLE_PROGRESS_BARS", "1"), ("TQDM_DISABLE", "1"), ("TRANSFORMERS_VERBOSITY", "error"),
               ("TOKENIZERS_PARALLELISM", "false")):
    os.environ.setdefault(_k, _v)          # keep the terminal clean (no weight-loading bars)
import logging  # noqa: E402
for _n in ("huggingface_hub", "sentence_transformers", "transformers"):
    logging.getLogger(_n).setLevel(logging.ERROR)
from sklearn.feature_extraction.text import TfidfVectorizer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY_PATH = os.path.join(ROOT, "data", "policy.md")

EMBED_MODELS = {"minilm": "sentence-transformers/all-MiniLM-L6-v2", "bge-small": "BAAI/bge-small-en-v1.5"}
_st_cache = {}


def chunk_policy(path=POLICY_PATH):
    text = open(path).read()
    parts = re.split(r"^## (P\d+) (.*)$", text, flags=re.M)
    chunks = []
    for i in range(1, len(parts), 3):
        cid, title, body = parts[i], parts[i + 1].strip(), parts[i + 2].strip()
        chunks.append({"id": cid, "title": title, "text": f"{title}. {body}"})
    return chunks


def fixed_chunks(path=POLICY_PATH, size=200):
    """Baseline for the chunking comparison only (NOT used in the agent)."""
    words = open(path).read().split()
    return [{"id": f"F{i}", "text": " ".join(words[i:i + size])} for i in range(0, len(words), size)]


def load_case_notes(db_path=None):
    db_path = db_path or os.environ.get("FRAUD_DB", os.path.join(ROOT, "data", "fraud.db"))
    c = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    rows = c.execute("SELECT note_id,text,outcome FROM case_notes").fetchall()
    c.close()
    return [{"id": r[0], "text": r[1], "outcome": r[2]} for r in rows]


class Index:
    def __init__(self, docs, backend="tfidf"):
        self.docs, self.backend = docs, backend
        texts = [d["text"] for d in docs]
        if backend == "tfidf":
            self.vec = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, stop_words="english")
            self.M = self.vec.fit_transform(texts)
        elif backend == "bm25":
            from rank_bm25 import BM25Okapi
            self.tok = lambda s: re.findall(r"\w+", s.lower())
            self.bm = BM25Okapi([self.tok(t) for t in texts])
        elif backend in EMBED_MODELS:
            from sentence_transformers import SentenceTransformer
            if backend not in _st_cache:
                _st_cache[backend] = SentenceTransformer(EMBED_MODELS[backend], local_files_only=True)
            self.model = _st_cache[backend]
            self.E = self.model.encode(texts, normalize_embeddings=True)
        else:
            raise ValueError(backend)

    def scores(self, q):
        if self.backend == "tfidf":
            return (self.M @ self.vec.transform([q]).T).toarray().ravel()
        if self.backend == "bm25":
            s = self.bm.get_scores(self.tok(q))
            return s / (max(s.max(), 1e-9))
        return self.E @ self.model.encode([q], normalize_embeddings=True)[0]

    def search(self, q, k=3, cutoff=0.0):
        s = self.scores(q)
        order = np.argsort(-s)[:k]
        return [{**self.docs[i], "score": round(float(s[i]), 3)} for i in order if s[i] >= cutoff]


class Retriever:
    """Holds the two separate indexes + configured cutoffs."""

    def __init__(self, policy_backend="bge-small", case_backend="tfidf", policy_cutoff=0.55, case_cutoff=0.4,
                 k_policy=3, k_case=2):
        self.policy_backend_used = policy_backend
        try:
            self.policy = Index(chunk_policy(), policy_backend)
        except Exception:  # noqa: BLE001 - embedding model not available offline: degrade to lexical
            self.policy_backend_used, policy_cutoff = "tfidf", 0.10
            self.policy = Index(chunk_policy(), "tfidf")
        self.cases = Index(load_case_notes(), case_backend)
        self.pc, self.cc, self.kp, self.kc = policy_cutoff, case_cutoff, k_policy, k_case

    def policy_clauses(self, q):
        return self.policy.search(q, self.kp, self.pc)

    def precedents(self, q):
        return self.cases.search(q, self.kc, self.cc)
