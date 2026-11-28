#!/usr/bin/env python3
"""
Compute siteRadius & siteFocusScore across built Astro dist/ pages on CPU
using intfloat/multilingual-e5-small. Excludes noindex utility routes.
Install once: pip install --only-binary=:all: sentence-transformers beautifulsoup4 numpy
"""
import argparse
import sys
from collections import defaultdict
from pathlib import Path

try:
    from bs4 import BeautifulSoup
except ImportError as exc:
    print(
        f"[ERROR] Missing beautifulsoup4 ({exc}). Install with:\n"
        f"  pip install --only-binary=:all: beautifulsoup4 numpy sentence-transformers",
        file=sys.stderr,
    )
    sys.exit(2)

EXCLUDE_DIRS = {"r", "terms", "privacy", "404", "500"}


def extract_blocks(html_path: Path) -> list[str]:
    soup = BeautifulSoup(html_path.read_text(encoding="utf-8", errors="ignore"), "html.parser")
    if soup.find("meta", attrs={"name": "robots", "content": lambda c: c and "noindex" in c.lower()}):
        return []
    for tag in soup(["script", "style", "nav", "footer", "header", "noscript", "svg"]):
        tag.decompose()
    main = soup.find("main") or soup.body
    if not main:
        return []
    blocks = [el.get_text(" ", strip=True) for el in main.find_all(["h1", "h2", "h3", "p", "li", "td"])]
    return [b for b in blocks if len(b.split()) >= 5]


def chunk_words(text: str, words_per_chunk: int = 180, max_chunks: int = 8) -> list[str]:
    words = text.split()
    return [" ".join(words[i:i + words_per_chunk]) for i in range(0, len(words), words_per_chunk)][:max_chunks]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dist", default="dist", help="Path to Astro dist/ directory")
    parser.add_argument("--top-outliers", type=int, default=12)
    parser.add_argument("--extract-only", action="store_true", help="Parse dist/ HTML, strip boilerplate, and report chunk counts without loading ML weights")
    args = parser.parse_args()

    dist_dir = Path(args.dist).resolve()
    pages: list[tuple[str, list[str]]] = []
    block_freq: dict[str, int] = defaultdict(int)

    for html_file in sorted(dist_dir.rglob("index.html")):
        rel_parts = html_file.relative_to(dist_dir).parts
        if rel_parts and rel_parts[0] in EXCLUDE_DIRS:
            continue
        url_path = "/" if len(rel_parts) == 1 else "/" + "/".join(rel_parts[:-1]) + "/"
        blocks = extract_blocks(html_file)
        if not blocks:
            continue
        pages.append((url_path, blocks))
        for b in set(blocks):
            block_freq[b] += 1

    boilerplate = {b for b, c in block_freq.items() if (c / max(len(pages), 1)) > 0.30}
    print(f"Pages parsed: {len(pages)} | Boilerplate blocks removed: {len(boilerplate)}")

    pieces: list[str] = []
    owners: list[int] = []
    valid_urls: list[str] = []

    for url_path, blocks in pages:
        clean_text = " ".join(b for b in blocks if b not in boilerplate)
        chunks = chunk_words(clean_text)
        if not chunks:
            continue
        owner_id = len(valid_urls)
        valid_urls.append(url_path)
        for ch in chunks:
            pieces.append("query: " + ch)
            owners.append(owner_id)

    if args.extract_only:
        print(f"Valid indexable pages: {len(valid_urls)} | Total chunks prepared: {len(pieces)}")
        return

    try:
        import numpy as np
        from sentence_transformers import SentenceTransformer
    except ImportError as exc:
        print(
            f"[ERROR] Missing ML dependency ({exc}). Install numpy + sentence-transformers in a Debian Python 3.13 venv, or run --extract-only.",
            file=sys.stderr,
        )
        sys.exit(2)

    model = SentenceTransformer("intfloat/multilingual-e5-small", device="cpu")
    model.max_seq_length = 256

    chunk_vecs = model.encode(pieces, normalize_embeddings=True, batch_size=32, show_progress_bar=False)
    owners_arr = np.array(owners)

    page_vecs = []
    for i in range(len(valid_urls)):
        mean_v = chunk_vecs[owners_arr == i].mean(axis=0)
        page_vecs.append(mean_v / np.linalg.norm(mean_v))
    page_matrix = np.vstack(page_vecs)

    mean_vec = page_matrix.mean(axis=0)
    site_focus = float(np.linalg.norm(mean_vec))
    centroid = mean_vec / site_focus
    distances = 1.0 - (page_matrix @ centroid)
    site_radius = float(distances.mean())

    print(f"\nsiteFocusScore: {site_focus:.4f} | siteRadius: {site_radius:.4f}")
    ranked = sorted(zip(valid_urls, distances), key=lambda x: x[1], reverse=True)
    print(f"\nTop {args.top_outliers} Semantic Outliers (distance > siteRadius={site_radius:.4f}):")
    for url, dist in ranked[:args.top_outliers]:
        flag = "OUTSIDE" if dist > site_radius else "inside "
        print(f"  [{flag}] {dist:.4f}  {url}")


if __name__ == "__main__":
    main()
