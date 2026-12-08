"""Placeholder detectors for development of the attestation layer (NOT the paper's IDS models; the
trained CNN / LSTM / BiLSTM / CNN-BiLSTM / Transformer models will come from paper4/train/).

ARCHS maps manifest model.arch -> constructor; the loader builds the module from the (verified)
manifest and loads the state dict into it. Detector bundles model + preprocessing + threshold:
score = P(attack); alarm iff score >= threshold.
"""
import numpy as np
import torch
from torch import nn


class MLP(nn.Module):
    def __init__(self, d_in=20, hidden=64, depth=2, n_out=2):
        super().__init__()
        layers, d = [], d_in
        for _ in range(depth):
            layers += [nn.Linear(d, hidden), nn.ReLU()]
            d = hidden
        layers.append(nn.Linear(d, n_out))
        self.net = nn.Sequential(*layers)

    def forward(self, x):
        return self.net(x)


class CNN1D(nn.Module):
    """Small 1-D CNN over the feature vector (stand-in for the paper's CNN family)."""

    def __init__(self, d_in=20, channels=32, n_out=2):
        super().__init__()
        self.conv = nn.Sequential(nn.Conv1d(1, channels, 3, padding=1), nn.ReLU(),
                                  nn.Conv1d(channels, channels, 3, padding=1), nn.ReLU(),
                                  nn.AdaptiveAvgPool1d(1))
        self.head = nn.Linear(channels, n_out)

    def forward(self, x):
        return self.head(self.conv(x.unsqueeze(1)).squeeze(-1))


ARCHS = {"mlp": MLP, "cnn1d": CNN1D}


def build(arch, arch_kwargs):
    if arch not in ARCHS:
        raise ValueError(f"unknown arch {arch!r}")
    return ARCHS[arch](**arch_kwargs)


def n_params(model):
    return sum(p.numel() for p in model.parameters())


class Detector:
    """What actually runs on the gateway: preprocessing -> model -> threshold."""

    def __init__(self, model, threshold, preprocessing, feature_schema):
        self.model = model.eval()
        self.threshold = float(threshold)
        self.preprocessing = preprocessing          # {"kind": "standard", "mean": [...], "std": [...]}
        self.feature_schema = feature_schema        # {"features": [...], "dtype": "float32"}
        self._mean = np.asarray(preprocessing["mean"], dtype=np.float64)
        self._std = np.asarray(preprocessing["std"], dtype=np.float64)

    def effective_preprocessing(self):
        """The preprocessing object rebuilt from the arrays actually used by score() (so a re-hash
        covers in-memory edits of the arrays, not just of the parsed JSON)."""
        p = dict(self.preprocessing)
        p["mean"], p["std"] = self._mean.tolist(), self._std.tolist()
        return p

    @torch.no_grad()
    def score(self, x):
        z = (np.asarray(x, dtype=np.float64) - self._mean) / self._std
        logits = self.model(torch.as_tensor(z, dtype=torch.float32))
        return torch.softmax(logits, dim=-1)[:, 1].numpy()

    def predict(self, x):
        return (self.score(x) >= self.threshold).astype(np.int64)
