# WireAgent design

## Goal

Show how a bank can let an AI agent do the reading and drafting on a wire exception while a person keeps the decision, with a record of every step.

## Flow

```
case -> read and validate -> screen outside text -> retrieve policy -> model proposes
     -> check the answer -> PERSON DECIDES -> decision record
              every step -> hash-chained audit log
```

The output is a decision record. The bank's payment system acts on it under its own controls, including dual approval where the bank requires it.

## Controls

| Risk | Control | In the prototype |
|---|---|---|
| Agent moves money | No release method exists, and the tool policy blocks any tool it does not list | Yes, tested |
| Payer hides instructions in a name or remittance line | SentinelAI scans outside text first. On a hit the model is not called and the case escalates | Yes, with pattern rules that catch obvious attempts only |
| Model invents a policy | Citations must match excerpts that were retrieved | Yes. This proves the policy exists, not that it supports the rationale |
| Model is unsure | Confidence below 0.75 escalates | Yes. The threshold is a placeholder |
| Model suggests releasing a broken message | Validation errors override it | Yes |
| Model or parser fails | Escalate | Yes |
| Agent approves itself | Its own identity is refused as reviewer | Yes. The host application must authenticate people |
| Log is altered | Each entry holds the hash of the previous one | Yes, see below |
| Reviewer approves by habit | Require a reason to disagree, sample decisions, measure review time | Only the first |

## The audit log is tamper-evident, not immutable

A hash chain reveals an edit, a removal or a reordering. It cannot stop someone with file access from rewriting the whole file or cutting off its end. Production needs write-once storage and the latest hash saved in a separate system. Until both exist, this project does not describe the log as immutable.

The log also holds payment details in the model's rationale. Retention, access and encryption need a design before any real data is used.

## Confidence scores

A language model's confidence is its own estimate, not a measured probability. Before the threshold means anything, it must be compared with outcomes on a labelled test set. The scripted model's scores are invented.

## Not built yet

- A real language model behind `IDispositionModel`
- Retrieval over real documents: the prototype has four invented procedures and keyword search
- A reviewer screen, sign-in and roles
- Persistent case state: pending proposals live in memory and are lost on restart
- An evaluation set
