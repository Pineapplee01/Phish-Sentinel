"""
Phishing Sentinel - DistilBERT Fine-tuning Script
"""

import json
import logging
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Tuple, Any
import pandas as pd
import torch
from torch.utils.data import Dataset, DataLoader
from transformers import (
    DistilBertForSequenceClassification,
    AutoTokenizer,
    PreTrainedTokenizer,
    get_linear_schedule_with_warmup,
)

from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_recall_fscore_support
from tqdm import tqdm

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from config.paths import DISTILBERT_BASE_DIR, DISTILBERT_FINETUNED_DIR, DATASET_DIR, PHISHING_DATASET_DIR, DATASET_FILES


@dataclass
class TrainingConfig:
    pretrained_path: Path = field(default_factory=lambda: DISTILBERT_BASE_DIR)
    output_path: Path = field(default_factory=lambda: DISTILBERT_FINETUNED_DIR)
    epochs: int = 3
    batch_size: int = 16
    learning_rate: float = 2e-5
    max_length: int = 512
    warmup_ratio: float = 0.1
    weight_decay: float = 0.01
    max_grad_norm: float = 1.0
    test_size: float = 0.2
    random_seed: int = 42
    device: str = field(default_factory=lambda: "cuda" if torch.cuda.is_available() else "cpu")
    save_best_only: bool = True
    early_stopping_patience: int = 3

    def __post_init__(self):
        self.pretrained_path = Path(self.pretrained_path)
        self.output_path = Path(self.output_path)

    def to_dict(self) -> Dict[str, Any]:
        return {k: str(v) if isinstance(v, Path) else v for k, v in self.__dict__.items()}

    def save(self, path: Path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2)

class PhishingDataset(Dataset):
    def __init__(self, texts: List[str], labels: List[int], tokenizer: PreTrainedTokenizer, max_length: int = 512):
        self.texts, self.labels, self.tokenizer, self.max_length = texts, labels, tokenizer, max_length

    def __len__(self): return len(self.texts)

    def __getitem__(self, idx: int) -> Dict[str, torch.Tensor]:
        enc = self.tokenizer(str(self.texts[idx]), truncation=True, max_length=self.max_length, padding="max_length", return_tensors="pt")
        return {"input_ids": enc["input_ids"].squeeze(0), "attention_mask": enc["attention_mask"].squeeze(0), "label": torch.tensor(self.labels[idx], dtype=torch.long)}

class DatasetLoader:
    CSV_CONFIGS = [("Nazario.csv", "body", "label"), ("CEAS_08.csv", "body", "label"), ("Enron.csv", "body", "label"), ("Ling.csv", "body", "label"), ("Nigerian_Fraud.csv", "body", "label"), ("SpamAssasin.csv", "body", "label")]

    def __init__(self, dataset_dir: Path = DATASET_DIR):
        self.dataset_dir, self.phishing_dir = dataset_dir, dataset_dir / "Phishing-Email-Dataset"
        self.texts, self.labels = [], []

    def load(self) -> Tuple[List[str], List[int]]:
        self.texts, self.labels = [], []
        self._load_csv(); self._load_folders(); self._load_generic()
        logger.info(f"Loaded {len(self.texts)} samples (Phishing: {sum(self.labels)}, Legit: {len(self.labels)-sum(self.labels)})")
        return self.texts, self.labels

    def _load_csv(self):
        if not self.phishing_dir.exists(): return
        for name, txt_col, lbl_col in self.CSV_CONFIGS:
            path = self.phishing_dir / name
            if not path.exists(): continue
            try:
                df = pd.read_csv(path, encoding="utf-8", on_bad_lines="skip").dropna(subset=[txt_col, lbl_col])
                self.texts.extend(df[txt_col].astype(str).tolist()); self.labels.extend(df[lbl_col].astype(int).tolist())
                logger.info(f"Loaded {len(df)} from {name}")
            except Exception as e: logger.warning(f"Failed {name}: {e}")

    def _load_folders(self):
        for folder, lbl in [("phishing", 1), ("legitimate", 0)]:
            d = self.dataset_dir / folder
            if not d.exists(): continue
            for f in d.glob("*.txt"):
                try: self.texts.append(f.read_text(encoding="utf-8", errors="ignore")); self.labels.append(lbl)
                except: pass

    def _load_generic(self):
        csv = self.dataset_dir / "emails.csv"
        if csv.exists():
            try:
                df = pd.read_csv(csv)
                if "text" in df.columns and "label" in df.columns:
                    self.texts.extend(df["text"].astype(str).tolist()); self.labels.extend(df["label"].astype(int).tolist())
            except: pass


class PhishingModelTrainer:
    def __init__(self, config: TrainingConfig):
        self.config, self.model, self.tokenizer, self.optimizer, self.scheduler = config, None, None, None, None
        self.train_loader, self.val_loader, self.best_f1, self.history = None, None, 0.0, []

    def setup(self, texts: List[str], labels: List[int]):
        train_t, val_t, train_l, val_l = train_test_split(texts, labels, test_size=self.config.test_size, random_state=self.config.random_seed, stratify=labels)
        logger.info(f"Train: {len(train_t)}, Val: {len(val_t)}")
        self.tokenizer = AutoTokenizer.from_pretrained(str(self.config.pretrained_path), local_files_only=True)
        self.train_loader = DataLoader(PhishingDataset(train_t, train_l, self.tokenizer, self.config.max_length), batch_size=self.config.batch_size, shuffle=True)
        self.val_loader = DataLoader(PhishingDataset(val_t, val_l, self.tokenizer, self.config.max_length), batch_size=self.config.batch_size)
        self.model = DistilBertForSequenceClassification.from_pretrained(str(self.config.pretrained_path), num_labels=2, local_files_only=True).to(self.config.device)
        self.optimizer = torch.optim.AdamW(self.model.parameters(), lr=self.config.learning_rate, weight_decay=self.config.weight_decay)
        total = len(self.train_loader) * self.config.epochs
        self.scheduler = get_linear_schedule_with_warmup(self.optimizer, num_warmup_steps=int(total*self.config.warmup_ratio), num_training_steps=total)

    def train_epoch(self, epoch: int) -> float:
        self.model.train(); total_loss = 0.0
        for batch in tqdm(self.train_loader, desc=f"Epoch {epoch+1}/{self.config.epochs}"):
            ids, mask, lbl = batch["input_ids"].to(self.config.device), batch["attention_mask"].to(self.config.device), batch["label"].to(self.config.device)
            self.optimizer.zero_grad()
            loss = self.model(input_ids=ids, attention_mask=mask, labels=lbl).loss
            total_loss += loss.item(); loss.backward()
            torch.nn.utils.clip_grad_norm_(self.model.parameters(), self.config.max_grad_norm)
            self.optimizer.step(); self.scheduler.step()
        return total_loss / len(self.train_loader)

    def evaluate(self) -> Dict[str, float]:
        self.model.eval(); preds, lbls = [], []
        with torch.no_grad():
            for batch in self.val_loader:
                ids, mask = batch["input_ids"].to(self.config.device), batch["attention_mask"].to(self.config.device)
                preds.extend(torch.argmax(self.model(input_ids=ids, attention_mask=mask).logits, dim=-1).cpu().numpy())
                lbls.extend(batch["label"].numpy())
        acc = accuracy_score(lbls, preds); prec, rec, f1, _ = precision_recall_fscore_support(lbls, preds, average="binary")
        return {"accuracy": acc, "precision": prec, "recall": rec, "f1": f1}

    def save_model(self):
        self.config.output_path.mkdir(parents=True, exist_ok=True)
        self.model.save_pretrained(str(self.config.output_path)); self.tokenizer.save_pretrained(str(self.config.output_path))
        self.config.save(self.config.output_path / "training_config.json")
        with open(self.config.output_path / "training_history.json", "w") as f: json.dump(self.history, f, indent=2)
        logger.info(f"Saved to {self.config.output_path}")

    def train(self):
        logger.info(f"Training config: {self.config.to_dict()}")
        no_improve = 0
        for epoch in range(self.config.epochs):
            loss = self.train_epoch(epoch); metrics = self.evaluate()
            logger.info(f"Epoch {epoch+1} - Loss: {loss:.4f}, Acc: {metrics['accuracy']:.4f}, P: {metrics['precision']:.4f}, R: {metrics['recall']:.4f}, F1: {metrics['f1']:.4f}")
            self.history.append({"epoch": epoch+1, "loss": loss, **metrics})
            if metrics["f1"] > self.best_f1:
                self.best_f1, no_improve = metrics["f1"], 0
                if self.config.save_best_only: self.save_model()
            else:
                no_improve += 1
                if no_improve >= self.config.early_stopping_patience: logger.info(f"Early stop at epoch {epoch+1}"); break
        if not self.config.save_best_only: self.save_model()
        logger.info(f"Done! Best F1: {self.best_f1:.4f}")


def main():
    import argparse
    p = argparse.ArgumentParser(description="Fine-tune DistilBERT", formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    p.add_argument("--epochs", type=int, default=3); p.add_argument("--batch-size", type=int, default=16)
    p.add_argument("--lr", type=float, default=2e-5); p.add_argument("--max-length", type=int, default=512)
    p.add_argument("--device", type=str, default=None); p.add_argument("--test-size", type=float, default=0.2)
    p.add_argument("--seed", type=int, default=42); p.add_argument("--early-stopping", type=int, default=3)
    args = p.parse_args()
    
    config = TrainingConfig(epochs=args.epochs, batch_size=args.batch_size, learning_rate=args.lr, max_length=args.max_length, device=args.device or ("cuda" if torch.cuda.is_available() else "cpu"), test_size=args.test_size, random_seed=args.seed, early_stopping_patience=args.early_stopping)
    loader = DatasetLoader(); texts, labels = loader.load()
    if not texts: logger.error("No data!"); return
    trainer = PhishingModelTrainer(config); trainer.setup(texts, labels); trainer.train()


if __name__ == "__main__":
    main()
