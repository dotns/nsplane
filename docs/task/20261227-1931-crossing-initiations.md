# 20261227-1931-crossing-initiations Keep the open initiation when handshakes cross

- **status**: completed
- **priority**: P1
- **owner**: crossing-initiations/jfz2qox7
- **createdAt**: 2026-12-27 19:31

## Description

Two peers whose handshake initiations cross can each replace their own open initiation
whenever a local packet follows the answer, so every response is refused and neither side
gets a session. A looping pair sends up to 75 initiations a second.

Acceptance: a pair with one unanswered initiation each, crossing initiations and one local
packet at each end after the answer has a session after the two responses and sends no
third initiation. A pair that loses both responses connects by the retry timer. The rate
of initiations stays within the protocol timers.

## ActiveForm

Keeping the open initiation when handshakes cross.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

See the [implementation plan](../plan/20261227-1931-crossing-initiations.md).

The five regression tests failed before the fix: each sent a third initiation.

Two cores on a delayed wire, 20 pairs per case, one earlier unanswered initiation at each
end, one packet after every handshake message: before, 0 of 20 connected in 40 s at 50 ms
one way, with 38 initiations a second. After, all pairs connected at 5, 25, 50, 100 and
200 ms after three one-way delays, with 2 initiations each. With 20 % loss, 100 of 100
pairs had a session within 60 s.

- complete: The workspace gate passed, with 2857 Nextest cases passing and 38 skipped.
