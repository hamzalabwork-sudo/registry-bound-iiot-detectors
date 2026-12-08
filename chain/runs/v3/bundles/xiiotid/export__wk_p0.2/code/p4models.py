"""The five detectors for tabular flow/packet feature vectors (one row = one independent sample).

Input: x in R^d (the preprocessed feature vector, fixed column order from p4data.Prep). Output: K logits
(K = 2 for the binary task, K = #classes for multiclass). No model looks at more than one row.

Sequence view of a row (LSTM, BiLSTM, Transformer): every scalar feature j becomes one token through a
feature-specific affine map e_j = x_j * w_j + b_j (the FT-Transformer feature tokenizer). The three sequence models
share this tokenizer and differ only in the encoder, so the comparison isolates the encoder. Chunking k adjacent
features into one token would cut the sequence length by k, but would tie unrelated columns together through
their arbitrary audit order and give the recurrent models a different input view than the Transformer; with
d <= ~100 inputs the per-feature sequence is affordable (see bench.py for the latency cost).
CNN and CNN-BiLSTM convolve over the feature vector as a 1-channel signal (the usual 1-D CNN IDS formulation);
the convolution is local in the fixed column order, and flattening (instead of global pooling) keeps feature
identity.

Grid: every model has exactly 6 configurations = 3 capacities x 2 learning rates (GRID below). Dropout 0.1 everywhere.
"""
import torch
import torch.nn as nn

DROPOUT = 0.1
LRS = [1e-3, 3e-4]
CAPACITY = {
    "cnn":        [{"c": 16}, {"c": 32}, {"c": 64}],
    "lstm":       [{"tok": 16, "hidden": 32, "layers": 1}, {"tok": 16, "hidden": 64, "layers": 2},
                   {"tok": 16, "hidden": 128, "layers": 2}],
    "bilstm":     [{"tok": 16, "hidden": 32, "layers": 1}, {"tok": 16, "hidden": 64, "layers": 2},
                   {"tok": 16, "hidden": 128, "layers": 2}],
    "cnn_bilstm": [{"c": 16, "hidden": 32}, {"c": 32, "hidden": 64}, {"c": 64, "hidden": 128}],
    "transformer": [{"d_token": 32, "blocks": 1, "heads": 4}, {"d_token": 64, "blocks": 2, "heads": 4},
                    {"d_token": 96, "blocks": 3, "heads": 4}],
}
MODELS = list(CAPACITY)
GRID = {m: [dict(cap, lr=lr, cap_index=i) for i, cap in enumerate(caps) for lr in LRS] for m, caps in CAPACITY.items()}
# config index k in 0..5: capacity k // 2, learning rate LRS[k % 2]


class FeatureTokenizer(nn.Module):
    """x (B, d) -> tokens (B, d, m): e_j = x_j * W[j] + B[j]."""

    def __init__(self, d, m):
        super().__init__()
        self.weight = nn.Parameter(torch.empty(d, m))
        self.bias = nn.Parameter(torch.empty(d, m))
        bound = m ** -0.5
        nn.init.uniform_(self.weight, -bound, bound)
        nn.init.uniform_(self.bias, -bound, bound)

    def forward(self, x):
        return x.unsqueeze(-1) * self.weight + self.bias


def _conv_block(cin, cout):
    return [nn.Conv1d(cin, cout, 3, padding=1), nn.BatchNorm1d(cout), nn.ReLU()]


class CNN1D(nn.Module):
    def __init__(self, d, K, c, **_):
        super().__init__()
        self.features = nn.Sequential(*_conv_block(1, c), *_conv_block(c, c), nn.MaxPool1d(2, ceil_mode=True),
                                      *_conv_block(c, 2 * c), *_conv_block(2 * c, 2 * c), nn.MaxPool1d(2, ceil_mode=True))
        L = -(-(-(-d // 2)) // 2)
        self.head = nn.Sequential(nn.Flatten(), nn.Dropout(DROPOUT), nn.Linear(2 * c * L, 4 * c), nn.ReLU(),
                                  nn.Dropout(DROPOUT), nn.Linear(4 * c, K))

    def forward(self, x):
        return self.head(self.features(x.unsqueeze(1)))


class RNN(nn.Module):
    def __init__(self, d, K, tok, hidden, layers, bidirectional, **_):
        super().__init__()
        self.tok = FeatureTokenizer(d, tok)
        self.rnn = nn.LSTM(tok, hidden, num_layers=layers, batch_first=True, bidirectional=bidirectional,
                           dropout=DROPOUT if layers > 1 else 0.0)
        out = hidden * (2 if bidirectional else 1)
        self.bi = bidirectional
        self.head = nn.Sequential(nn.LayerNorm(out), nn.Dropout(DROPOUT), nn.Linear(out, out), nn.ReLU(),
                                  nn.Linear(out, K))

    def forward(self, x):
        _, (h, _) = self.rnn(self.tok(x))
        z = torch.cat([h[-2], h[-1]], dim=1) if self.bi else h[-1]     # last layer, final state(s)
        return self.head(z)


class CNNBiLSTM(nn.Module):
    def __init__(self, d, K, c, hidden, **_):
        super().__init__()
        self.conv = nn.Sequential(*_conv_block(1, c), *_conv_block(c, c), nn.MaxPool1d(2, ceil_mode=True))
        self.rnn = nn.LSTM(c, hidden, num_layers=1, batch_first=True, bidirectional=True)
        self.head = nn.Sequential(nn.LayerNorm(2 * hidden), nn.Dropout(DROPOUT), nn.Linear(2 * hidden, 2 * hidden),
                                  nn.ReLU(), nn.Linear(2 * hidden, K))

    def forward(self, x):
        s = self.conv(x.unsqueeze(1)).transpose(1, 2)        # (B, ceil(d/2), c)
        _, (h, _) = self.rnn(s)
        return self.head(torch.cat([h[-2], h[-1]], dim=1))


class FTTransformer(nn.Module):
    """Feature tokenizer + [CLS] + pre-norm Transformer encoder blocks; prediction from the [CLS] token."""

    def __init__(self, d, K, d_token, blocks, heads, **_):
        super().__init__()
        self.tok = FeatureTokenizer(d, d_token)
        self.cls = nn.Parameter(torch.empty(1, 1, d_token))
        nn.init.uniform_(self.cls, -d_token ** -0.5, d_token ** -0.5)
        layer = nn.TransformerEncoderLayer(d_token, heads, dim_feedforward=2 * d_token, dropout=DROPOUT,
                                           activation="gelu", batch_first=True, norm_first=True)
        self.enc = nn.TransformerEncoder(layer, blocks, enable_nested_tensor=False)
        self.head = nn.Sequential(nn.LayerNorm(d_token), nn.ReLU(), nn.Linear(d_token, K))

    def forward(self, x):
        t = self.tok(x)
        t = torch.cat([self.cls.expand(len(t), -1, -1), t], dim=1)
        return self.head(self.enc(t)[:, 0])


def build(model, d, K, cfg):
    hp = {k: v for k, v in cfg.items() if k not in ("lr", "cap_index")}
    if model == "cnn":
        return CNN1D(d, K, **hp)
    if model == "lstm":
        return RNN(d, K, bidirectional=False, **hp)
    if model == "bilstm":
        return RNN(d, K, bidirectional=True, **hp)
    if model == "cnn_bilstm":
        return CNNBiLSTM(d, K, **hp)
    if model == "transformer":
        return FTTransformer(d, K, **hp)
    raise KeyError(model)


def n_params(net):
    return int(sum(p.numel() for p in net.parameters()))


@torch.inference_mode()
def predict_logits(net, X, device, bs=4096):
    """X: float32 numpy (n, d) or tensor -> float32 numpy logits (n, K). Eval mode, fixed batch size."""
    import numpy as np
    net.eval()
    Xt = torch.as_tensor(X)
    out = []
    for i in range(0, len(Xt), bs):
        out.append(net(Xt[i:i + bs].to(device, non_blocking=True)).float().cpu())
    return torch.cat(out).numpy().astype(np.float32)
