# 20261227-2018-answered-session-slot Keep answered sessions out of the sending slot

- **status**: completed
- **priority**: P3
- **owner**: answered-session-slot/190o2f0k
- **createdAt**: 2026-12-27 20:18

## Description

A session this side answers an initiation with is used for sending before the initiator
confirmed it whenever its index falls into the slot of the current session, and a working
session in that slot is replaced.

Acceptance: with 0 to 8 earlier unanswered initiations in a new tunnel, and with 9 answered
initiations in a row on an established pair, an answered session sends nothing before the
initiator's first transport message on it, and the initiator still reads the responder's
packets on the old session.

## ActiveForm

Keeping answered sessions out of the sending slot.

## Dependencies

- **blocked by**: 20261227-1931-crossing-initiations
- **blocks**: (none)

## Notes

See the [implementation plan](../plan/20261227-2018-answered-session-slot.md).

Both regression tests failed before the fix: the new tunnel at 7 earlier initiations, the
established pair at the 8th answer.

`tickets_keep_their_session_through_a_rekey_until_it_is_gone` relied on the defect: it never
delivered the initiator's confirmation and expected the responder to send on the eighth
session anyway. It now sends a packet of the initiator first.

- complete: The workspace gate passed, with 2859 Nextest cases passing and 38 skipped.
