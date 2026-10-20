"""
Tests for M3's bounded in-memory event store (app/services/event_store.py).

Uses pytest-asyncio for async test support.
"""
from __future__ import annotations

import pytest
import pytest_asyncio

from app.services.event_store import EventStore


# Use a fresh EventStore instance in each test — never the module singleton.


@pytest.mark.asyncio
async def test_append_returns_string_id():
    es = EventStore(capacity=10)
    event_id = await es.append({"method": "GET", "endpoint": "/health"})
    assert isinstance(event_id, str)
    assert len(event_id) > 0


@pytest.mark.asyncio
async def test_list_all_returns_stored_event():
    es = EventStore(capacity=10)
    await es.append({"method": "POST", "endpoint": "/ingest"})
    events = await es.list_all()
    assert len(events) == 1
    assert events[0]["method"] == "POST"


@pytest.mark.asyncio
async def test_event_id_attached_to_stored_event():
    es = EventStore(capacity=10)
    event_id = await es.append({"endpoint": "/test"})
    events = await es.list_all()
    assert events[0]["_event_id"] == event_id


@pytest.mark.asyncio
async def test_multiple_appends():
    es = EventStore(capacity=10)
    ids = [await es.append({"n": i}) for i in range(5)]
    events = await es.list_all()
    assert len(events) == 5
    # All IDs must be unique.
    assert len(set(ids)) == 5


@pytest.mark.asyncio
async def test_capacity_eviction_drops_oldest():
    """When the store is full the oldest event must be evicted."""
    capacity = 3
    es = EventStore(capacity=capacity)
    for i in range(4):
        await es.append({"seq": i})
    events = await es.list_all()
    assert len(events) == capacity
    # The first event (seq=0) must be gone; seq=3 must be present.
    seqs = [e["seq"] for e in events]
    assert 0 not in seqs
    assert 3 in seqs


@pytest.mark.asyncio
async def test_list_all_returns_copy():
    """Modifying the returned list must not affect the store."""
    es = EventStore(capacity=10)
    await es.append({"x": 1})
    first_list = await es.list_all()
    first_list.clear()
    second_list = await es.list_all()
    assert len(second_list) == 1


@pytest.mark.asyncio
async def test_clear_resets_store():
    es = EventStore(capacity=10)
    await es.append({"data": "a"})
    await es.clear()
    events = await es.list_all()
    assert events == []


@pytest.mark.asyncio
async def test_capacity_property():
    es = EventStore(capacity=42)
    assert es.capacity == 42
