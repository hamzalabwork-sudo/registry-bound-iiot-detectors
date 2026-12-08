# bandwidth model (fitted on 9 readers)

f = 345 B per call, h = 2104 B per header, p = 4015 B per proof round; empty-block share in the window 0.897

| held-out interval | measured | predicted |
|---|---|---|
| 1 s | 3250 | 12405 |
| 10 s | 25798 | -6708 |
| 60 s | 15137 | 19703 |

| blocks / s | interval (s) | bytes / read | MB / day |
|---|---|---|---|
| 0.1 | 1 | 1291 | 111.6 |
| 0.1 | 10 | 3586 | 31.0 |
| 0.1 | 60 | 15744 | 22.7 |
| 0.1 | 600 | 15909 | 2.3 |
| 1.0 | 1 | 3586 | 309.8 |
| 1.0 | 10 | 24962 | 215.7 |
| 1.0 | 60 | 15909 | 22.9 |
| 1.0 | 600 | 15916 | 2.3 |
