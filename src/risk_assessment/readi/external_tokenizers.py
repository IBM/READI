from spacy.lang.en import English
from spacy.language import Language

from risk_assessment.readi.text_tokenizer import BaseTokenizer


class SpacyTokenizer(BaseTokenizer):
    def __init__(self, lang: type[Language] = English) -> None:
        self.lang = lang
        self.tokenizer = self.lang().tokenizer

    def span_tokenize(self, text: str) -> list[tuple[int, int]]:
        tokens = self.tokenizer(text)
        spans: list[tuple[int, int]] = [(token.idx, token.idx + len(token)) for token in tokens]
        return spans
