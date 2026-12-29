"""Tests for the human review queue."""

from __future__ import annotations

import pytest

from risk_assessment.review import ReviewDecision, ReviewPolicy, ReviewQueue, ReviewStatus


@pytest.fixture()
def queue() -> ReviewQueue:
    return ReviewQueue()


@pytest.fixture()
def text() -> str:
    return "Alice alice@example.com"


@pytest.fixture()
def entities() -> list[dict]:
    return [
        {"entity_type": "Person", "start": 0, "end": 5, "confidence": 0.99},
        {"entity_type": "Email", "start": 6, "end": 23, "confidence": 0.5},
    ]


class TestReviewPolicy:
    def test_confidence_threshold(self):
        policy = ReviewPolicy(max_confidence=0.85)

        assert policy.should_review("Email", 0.5, "key")
        assert not policy.should_review("Email", 0.9, "key")
        assert policy.should_review("Email", None, "key")

    def test_entity_type_filter(self):
        policy = ReviewPolicy(entity_types=frozenset({"Email"}))

        assert policy.should_review("Email", 0.1, "key")
        assert not policy.should_review("Person", 0.1, "key")

    def test_sample_rate_extremes(self):
        assert ReviewPolicy(sample_rate=1.0).should_review("Email", 0.1, "key")
        assert not ReviewPolicy(sample_rate=0.0).should_review("Email", 0.1, "key")

    def test_sampling_is_deterministic(self):
        policy = ReviewPolicy(sample_rate=0.5, seed=7)

        first = policy.should_review("Email", 0.1, "doc-1:0:5:Email")
        second = policy.should_review("Email", 0.1, "doc-1:0:5:Email")

        assert first == second


class TestReviewQueue:
    def test_add_from_entities_filters(self, queue, text, entities):
        items = queue.add_from_entities("doc-1", text, entities, policy=ReviewPolicy(max_confidence=0.85))

        assert len(items) == 1
        assert items[0].entity_type == "Email"
        assert items[0].status is ReviewStatus.PENDING

    def test_add_item_validates_span(self, queue, text):
        with pytest.raises(ValueError, match="span"):
            queue.add_item("doc-1", text, start=5, end=3, entity_type="Email")

    def test_accept(self, queue, text, entities):
        item = queue.add_from_entities("doc-1", text, entities, policy=ReviewPolicy(max_confidence=1.0))[1]

        updated = queue.adjudicate(item.id, ReviewDecision.ACCEPT, reviewer="alice", rationale="confirmed")

        assert updated.status is ReviewStatus.ACCEPTED
        assert updated.reviewer == "alice"
        assert updated.rationale == "confirmed"
        assert len(updated.history) == 1
        assert updated.history[0].decision is ReviewDecision.ACCEPT

    def test_change_type(self, queue, text, entities):
        item = queue.add_from_entities("doc-1", text, entities, policy=ReviewPolicy(max_confidence=1.0))[1]

        updated = queue.adjudicate(
            item.id,
            ReviewDecision.CHANGE_TYPE,
            reviewer="alice",
            entity_type="Contact",
        )

        assert updated.status is ReviewStatus.MODIFIED
        assert updated.entity_type == "Contact"
        assert updated.span_text == "alice@example.com"

    def test_adjust_span(self, queue, text, entities):
        item = queue.add_from_entities("doc-1", text, entities, policy=ReviewPolicy(max_confidence=1.0))[1]

        updated = queue.adjudicate(
            item.id,
            ReviewDecision.ADJUST_SPAN,
            reviewer="alice",
            start=6,
            end=11,
        )

        assert updated.status is ReviewStatus.MODIFIED
        assert updated.span_text == "alice"

    def test_invalid_adjust_span(self, queue, text, entities):
        item = queue.add_from_entities("doc-1", text, entities, policy=ReviewPolicy(max_confidence=1.0))[1]

        with pytest.raises(ValueError, match="span"):
            queue.adjudicate(item.id, ReviewDecision.ADJUST_SPAN, reviewer="alice", start=5, end=3)

    def test_history_is_immutable_across_decisions(self, queue, text, entities):
        item = queue.add_from_entities("doc-1", text, entities, policy=ReviewPolicy(max_confidence=1.0))[1]
        queue.adjudicate(item.id, ReviewDecision.ACCEPT, reviewer="alice")

        updated = queue.adjudicate(item.id, ReviewDecision.REJECT, reviewer="bob", rationale="false positive")

        assert updated.status is ReviewStatus.REJECTED
        assert [event.decision for event in updated.history] == [
            ReviewDecision.ACCEPT,
            ReviewDecision.REJECT,
        ]
        assert updated.history[0].reviewer == "alice"

    def test_export_training_examples(self, queue, text, entities):
        items = queue.add_from_entities("doc-1", text, entities, policy=ReviewPolicy(max_confidence=1.0))
        queue.adjudicate(items[0].id, ReviewDecision.ACCEPT, reviewer="alice")
        queue.adjudicate(items[1].id, ReviewDecision.REJECT, reviewer="alice")

        examples = queue.export_training_examples()

        assert len(examples) == 1
        assert examples[0]["entity_type"] == "Person"
        assert examples[0]["span_text"] == "Alice"

    def test_persistence_round_trip(self, queue, text, entities, tmp_path):
        items = queue.add_from_entities("doc-1", text, entities, policy=ReviewPolicy(max_confidence=1.0))
        queue.adjudicate(items[1].id, ReviewDecision.CHANGE_TYPE, reviewer="alice", entity_type="Contact")
        path = tmp_path / "queue.json"

        queue.save(path)
        loaded = ReviewQueue.load(path)

        assert loaded.to_dict() == queue.to_dict()
        loaded_item = loaded.get(items[1].id)
        assert loaded_item is not None
        assert loaded_item.entity_type == "Contact"

    def test_unknown_item(self, queue):
        with pytest.raises(KeyError):
            queue.adjudicate("missing", ReviewDecision.ACCEPT, reviewer="alice")
