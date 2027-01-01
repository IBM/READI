# review

Human review and active-learning loop for detections (optional `review`
extra). Low-confidence or high-impact spans are queued for adjudication;
reviewer decisions are recorded as immutable history and exported as
training examples for custom recognizers.

::: risk_assessment.review.models

::: risk_assessment.review.queue

## Running the API

```bash
pip install 'readi-privacy[review]'
uvicorn risk_assessment.review.api:app
```

Submit detections for review:

```bash
curl -X POST http://localhost:8000/v1/reviews \\
  -H 'Content-Type: application/json' \\
  -d '{
    "document_id": "doc-1",
    "text": "Contact alice@example.com",
    "entities": [{"entity_type": "Email", "start": 8, "end": 25, "confidence": 0.4}],
    "policy": {"max_confidence": 0.85}
  }'
```

Adjudicate an item:

```bash
curl -X POST http://localhost:8000/v1/reviews/review-000001/adjudicate \\
  -H 'Content-Type: application/json' \\
  -d '{"decision": "accept", "reviewer": "alice", "rationale": "confirmed"}'
```

Decisions: `accept`, `reject`, `change_type` (requires `entity_type`), and
`adjust_span` (requires `start` and `end`). Every decision appends an
immutable event; the current state is the latest decision.

Export accepted/modified items as recognizer training examples:

```bash
curl http://localhost:8000/v1/reviews/export
```

## Python API

```python
from risk_assessment.review import ReviewPolicy, ReviewQueue

queue = ReviewQueue()
queue.add_from_entities("doc-1", text, detections, policy=ReviewPolicy(max_confidence=0.7))
queue.adjudicate("review-000001", "accept", reviewer="alice")
queue.save("review-queue.json")
```

Reviewer identity should come from the authenticated caller context in
production (see the `security` extra); the API accepts it explicitly so the
queue can also be used standalone.