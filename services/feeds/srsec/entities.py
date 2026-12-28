"""Unified entity graph model, phone normalization, and TeleScope rule export."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .watchlist import Watchlist


def normalize_phone(raw: str) -> dict:
    """Normalize a phone number to E.164, masked display label, and search variants."""
    cleaned = re.sub(r"[\s\-().]+", "", str(raw or "").strip())
    if not cleaned:
        return {"e164": "", "masked": "", "variants": []}

    # Handle placeholder patterns such as +45XXXXXXXX
    if "X" in cleaned.upper():
        return {
            "e164": cleaned,
            "masked": cleaned[:3] + " •••• " + cleaned[-4:] if len(cleaned) >= 7 else cleaned,
            "variants": [cleaned],
        }

    digits_only = re.sub(r"\D", "", cleaned)
    if cleaned.startswith("+"):
        e164 = "+" + digits_only
    elif cleaned.startswith("00") and len(digits_only) > 4:
        e164 = "+" + digits_only[2:]
    elif len(digits_only) == 8:
        # Default Danish local 8-digit number
        e164 = "+45" + digits_only
    else:
        e164 = "+" + digits_only if digits_only else cleaned

    variants: list[str] = []

    def _add(v: str) -> None:
        if v and v not in variants:
            variants.append(v)

    _add(e164)
    if e164.startswith("+"):
        _add("00" + e164[1:])

    # Danish +45 8-digit formatting
    if e164.startswith("+45") and len(e164) == 11:
        local = e164[3:]
        _add(local)
        _add(" ".join(local[i : i + 2] for i in range(0, 8, 2)))
        masked = f"+45 •••• {local[-4:]}"
    elif len(digits_only) >= 4:
        cc = e164[:3] if e164.startswith("+") else ""
        masked = f"{cc} •••• {digits_only[-4:]}".strip()
    else:
        masked = e164

    return {"e164": e164, "masked": masked, "variants": variants}


@dataclass
class Entity:
    id: str
    type: str
    label: str
    value: str = ""
    display_label: str = ""
    aliases: list[str] = field(default_factory=list)
    tech_stack: list[str] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    phone_variants: list[str] = field(default_factory=list)


def _infer_relation(a: Entity, b: Entity) -> str:
    pair = (a.type, b.type)
    mapping = {
        ("person", "email"): "uses_email",
        ("email", "person"): "uses_email",
        ("person", "phone"): "owns_phone",
        ("phone", "person"): "owns_phone",
        ("person", "company"): "affiliated_with",
        ("company", "person"): "affiliated_with",
        ("person", "domain"): "owns_domain",
        ("domain", "person"): "owns_domain",
        ("company", "domain"): "operates_domain",
        ("domain", "company"): "operates_domain",
        ("email", "domain"): "mail_domain",
        ("domain", "email"): "mail_domain",
    }
    return mapping.get(pair, "linked_to")


@dataclass
class EntityGraph:
    entities: dict[str, Entity] = field(default_factory=dict)
    adjacency: dict[str, list[str]] = field(default_factory=dict)
    edges: list[dict[str, str]] = field(default_factory=list)

    def related_ids(self, entity_id: str) -> list[str]:
        return list(self.adjacency.get(entity_id, []))

    def find_by_domain(self, domain: str) -> str | None:
        target = str(domain or "").strip().lower()
        for eid, ent in self.entities.items():
            if ent.type == "domain" and (ent.value.lower() == target or ent.label.lower() == target):
                return eid
        return None

    def find_by_email(self, email: str) -> str | None:
        target = str(email or "").strip().lower()
        for eid, ent in self.entities.items():
            if ent.type == "email" and (ent.value.lower() == target or ent.label.lower() == target):
                return eid
        return None

    def find_by_type(self, entity_type: str) -> list[Entity]:
        return [e for e in self.entities.values() if e.type == entity_type]

    def find_primary_person(self) -> str | None:
        people = self.find_by_type("person")
        return people[0].id if people else None

    def find_by_tech(self, tech: str) -> list[str]:
        """Entities whose own tech_stack lists the technology. No fallback: an unmatched
        technology must not be attributed to the first company."""
        t = str(tech or "").strip().lower()
        if not t:
            return []
        return [eid for eid, e in self.entities.items() if t in e.tech_stack]

    def owner_pivot(self, entity_id: str) -> str:
        """Return a short human-readable pivot chain leading to entity_id."""
        ent = self.entities.get(entity_id)
        if not ent:
            return entity_id
        neighbors = self.adjacency.get(entity_id, [])
        for pref_type in ("company", "person", "email"):
            for nid in neighbors:
                n = self.entities.get(nid)
                if n and n.type == pref_type:
                    return f"{nid} -> {entity_id}"
        return entity_id


def _synthesize_from_flat(wl: Watchlist) -> list[dict]:
    """Build a fallback entity list when watchlist.yaml only has flat keys."""
    out: list[dict] = []
    person_id = "person:primary"
    person_links: list[str] = []
    for i, em in enumerate(wl.emails):
        eid = f"email:email-{i}"
        person_links.append(eid)
        dom = em.split("@", 1)[1] if "@" in em else ""
        links = [person_id]
        if dom and dom in wl.domains:
            links.append(f"domain:{dom}")
        out.append({"id": eid, "type": "email", "label": em, "value": em, "links": links})
    for dom in wl.domains:
        did = f"domain:{dom}"
        person_links.append(did)
        out.append({"id": did, "type": "domain", "label": dom, "value": dom, "links": [person_id]})
    if wl.person or person_links:
        out.insert(
            0,
            {
                "id": person_id,
                "type": "person",
                "label": wl.person or "Primary",
                "aliases": list(wl.keywords),
                "tech_stack": list(wl.tech_stack),
                "links": person_links,
            },
        )
    return out


def load_entity_graph(wl: Watchlist) -> EntityGraph:
    """Load entities from a Watchlist and compute bidirectional adjacency and edges."""
    raw_list = wl.entities if wl.entities else _synthesize_from_flat(wl)
    entities: dict[str, Entity] = {}
    raw_links: dict[str, list[str]] = {}

    for item in raw_list:
        eid = str(item.get("id") or "").strip()
        etype = str(item.get("type") or "").strip().lower()
        if not eid or not etype:
            continue
        label = str(item.get("label") or item.get("value") or eid).strip()
        value = str(item.get("value") or label).strip()
        aliases = [str(a).strip().lower() for a in (item.get("aliases") or []) if str(a).strip()]
        tech_stack = [str(t).strip().lower() for t in (item.get("tech_stack") or []) if str(t).strip()]
        links = [str(l).strip() for l in (item.get("links") or []) if str(l).strip()]

        phone_variants: list[str] = []
        display_label = label
        if etype == "phone":
            norm = normalize_phone(value)
            value = norm["e164"]
            display_label = norm["masked"]
            phone_variants = norm["variants"]

        entities[eid] = Entity(
            id=eid,
            type=etype,
            label=label,
            value=value,
            display_label=display_label,
            aliases=aliases,
            tech_stack=tech_stack,
            links=[],
            phone_variants=phone_variants,
        )
        raw_links[eid] = links

    # Compute strictly bidirectional adjacency
    adj_sets: dict[str, set[str]] = {eid: set() for eid in entities}
    for src, targets in raw_links.items():
        for dst in targets:
            if dst in entities and dst != src:
                adj_sets[src].add(dst)
                adj_sets[dst].add(src)

    adjacency: dict[str, list[str]] = {}
    for eid, neighbors in adj_sets.items():
        ordered = sorted(neighbors)
        adjacency[eid] = ordered
        entities[eid].links = ordered

    # Deduplicated undirected edges
    seen_pairs: set[tuple[str, str]] = set()
    edges: list[dict[str, str]] = []
    # Prefer deterministic ordering: person -> company -> email -> phone -> domain
    type_rank = {"person": 0, "company": 1, "email": 2, "phone": 3, "domain": 4}
    for eid in sorted(entities.keys(), key=lambda x: (type_rank.get(entities[x].type, 9), x)):
        for nid in adjacency[eid]:
            pair = (min(eid, nid), max(eid, nid))
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            a, b = entities[eid], entities[nid]
            edges.append({"from_id": a.id, "to_id": b.id, "relation": _infer_relation(a, b)})

    return EntityGraph(entities=entities, adjacency=adjacency, edges=edges)


def export_telescope_rules(graph: EntityGraph) -> list[dict]:
    """Generate TeleScope keyword/regex rules covering all entities, aliases, domains, emails, and phone variants."""
    person_keywords: list[str] = []
    company_keywords: list[str] = []
    domain_keywords: list[str] = []
    email_keywords: list[str] = []
    phone_keywords: list[str] = []

    def _add(bucket: list[str], val: str) -> None:
        v = str(val or "").strip()
        if v and v not in bucket:
            bucket.append(v)

    for ent in graph.entities.values():
        if ent.type == "person":
            _add(person_keywords, ent.label)
            for a in ent.aliases:
                _add(person_keywords, a)
        elif ent.type == "company":
            _add(company_keywords, ent.label)
            for a in ent.aliases:
                _add(company_keywords, a)
        elif ent.type == "domain":
            _add(domain_keywords, ent.value)
        elif ent.type == "email":
            _add(email_keywords, ent.value)
        elif ent.type == "phone":
            for v in ent.phone_variants:
                _add(phone_keywords, v)

    rules: list[dict] = []
    if domain_keywords:
        rules.append({
            "name": "Watchlist domains",
            "keywords": domain_keywords,
            "regex": [],
            "exclude_keywords": [],
            "tags": ["severity:high", "category:domain", "source:entity-graph"],
            "enabled": True,
        })
    if email_keywords:
        rules.append({
            "name": "Watchlist emails",
            "keywords": email_keywords,
            "regex": [],
            "exclude_keywords": [],
            "tags": ["severity:critical", "category:email", "source:entity-graph"],
            "enabled": True,
        })
    if phone_keywords:
        rules.append({
            "name": "Watchlist phone variants",
            "keywords": phone_keywords,
            "regex": [],
            "exclude_keywords": [],
            "tags": ["severity:critical", "category:phone", "source:entity-graph"],
            "enabled": True,
        })
    if person_keywords or company_keywords:
        rules.append({
            "name": "Watchlist persons & companies",
            "keywords": person_keywords + company_keywords,
            "regex": [],
            "exclude_keywords": [],
            "tags": ["severity:high", "category:watchlist", "source:entity-graph"],
            "enabled": True,
        })
    return rules
