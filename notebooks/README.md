# READI notebooks

Start with the [five-minute quickstart](example-quickstart.ipynb), or browse
the full [notebook gallery](../docs/notebooks.md) for all 18 notebooks,
including required extras and runtime/network notes.

All notebooks are stored with executed outputs. To run them locally:

```bash
uv pip install -e ".[dev]"
uv run jupyter lab notebooks/example-quickstart.ipynb
```

Install the extras listed in the gallery for adapter, image, DICOM,
differential-privacy, Presidio, and REST notebooks.
