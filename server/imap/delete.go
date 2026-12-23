package imap

import (
	"context"
	"errors"
	"fmt"

	"github.com/migadu/go-imap"
	"github.com/migadu/sora/consts"
	"github.com/migadu/sora/helpers"
)

func (s *IMAPSession) Delete(ctx context.Context, mboxName string) error {
	ctx = s.pinnedContext(ctx)

	// First phase: Read-only validation with read lock
	acquired, release := s.mutexHelper.AcquireReadLockWithTimeout(ctx)
	if !acquired {
		s.DebugLog("failed to acquire read lock")
		return s.internalError("failed to acquire lock for delete")
	}
	AccountID := s.AccountID()
	release()

	// Middle phase: Database operations outside lock
	mailbox, err := s.server.rdb.GetMailboxByNameWithRetry(ctx, AccountID, mboxName)
	if err != nil {
		if err == consts.ErrMailboxNotFound {
			s.DebugLog("mailbox not found", "mailbox", mboxName)
			return &imap.Error{
				Type: imap.StatusResponseTypeNo,
				Code: imap.ResponseCodeNonExistent,
				Text: fmt.Sprintf("Mailbox '%s' not found", mboxName),
			}
		}
		return s.internalError("failed to fetch mailbox '%s': %v", mboxName, err)
	}

	// A default mailbox cannot be deleted. Ask of the mailbox the database found, not
	// of the client's spelling: the database decides which names are one mailbox
	// (LOWER(name), which depends on its collation), so "ſent" is a mailbox of its own
	// while "Jun\u212A" is Junk under a UTF-8 collation.
	if helpers.IsDefaultMailboxName(mailbox.Name) {
		s.DebugLog("attempt to delete special mailbox", "mailbox", mboxName)
		return &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeNoPerm,
			Text: fmt.Sprintf("Mailbox '%s' is a special mailbox and cannot be deleted", mboxName),
		}
	}

	// Check ACL permissions - requires 'x' (delete) right
	hasDeleteRight, err := s.server.rdb.CheckMailboxPermissionWithRetry(ctx, mailbox.ID, AccountID, 'x')
	if err != nil {
		return s.internalError("failed to check delete permission: %v", err)
	}
	if !hasDeleteRight {
		s.DebugLog("user does not have delete permission on mailbox", "mailbox", mboxName)
		return &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeNoPerm,
			Text: "You do not have permission to delete this mailbox",
		}
	}

	// RFC 3501 Section 6.3.4: It is an error to delete a mailbox that has
	// inferior hierarchical names.
	if mailbox.HasChildren {
		s.DebugLog("attempt to delete mailbox which has children", "mailbox", mboxName)
		return &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Text: fmt.Sprintf("Mailbox '%s' has children and cannot be deleted.", mboxName),
		}
	}

	own := s.beginOwnTreeChange()
	defer own.end()

	// Final phase: two-phase deletion. Mark the mailbox deleted (O(1) single-row
	// update) and return immediately; the background cleaner expunges its messages
	// and removes the row. This keeps DELETE off the per-mailbox lock for the whole
	// bulk expunge, which previously drove DELETE P99 to ~1 minute on large folders.
	// The user's 'x' right on a shared mailbox is checked again in the transaction.
	err = s.server.rdb.SoftDeleteMailboxWithRetry(ctx, mailbox.ID, AccountID)
	if errors.Is(err, consts.ErrMailboxHasChildren) {
		// A child was created after the pre-check above; the transaction caught it.
		return &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Text: fmt.Sprintf("Mailbox '%s' has children and cannot be deleted.", mboxName),
		}
	}
	if errors.Is(err, consts.ErrNotPermitted) {
		// The right was revoked since the check above, or a replica answered it.
		return &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeNoPerm,
			Text: "You do not have permission to delete this mailbox",
		}
	}
	if err != nil {
		return s.internalError("failed to delete mailbox '%s': %v", mboxName, err)
	}

	s.DebugLog("mailbox soft-deleted (pending background purge)", "mailbox", mboxName)
	s.useMasterDB.Store(true) // Pin session to master DB for read-your-writes consistency
	own.deleted(mailbox.ID)
	return nil
}
