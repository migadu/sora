package imap

import (
	"context"
	"errors"

	"github.com/migadu/go-imap"
	"github.com/migadu/go-imap/imapserver"
	"github.com/migadu/sora/db"
)

// Sort implements the SORT extension (RFC 5256), SORT=DISPLAY extension (RFC 5957),
// and ESORT extension (RFC 5267). It returns sorted message data according to the provided criteria.
func (s *IMAPSession) Sort(ctx context.Context, numKind imapserver.NumKind, sortCriteria []imap.SortCriterion, charset string, searchCriteria *imap.SearchCriteria, options *imap.SortOptions) (*imap.SortData, error) {
	if err := s.requireCapability(imap.CapSort, "SORT"); err != nil {
		return nil, err
	}
	for _, c := range sortCriteria {
		if c.Key == imap.SortKeyDisplayFrom || c.Key == imap.SortKeyDisplayTo {
			if err := s.requireCapability(imap.CapSortDisplay, "SORT "+string(c.Key)); err != nil {
				return nil, err
			}
		}
	}
	ctx = s.pinnedContext(ctx)

	// Reject pathologically complex/deep criteria before decoding or building a query.
	if err := s.validateSearchCriteria("SORT", searchCriteria); err != nil {
		return nil, err
	}

	// SORT shares the SEARCH rate limit; sorting a page's UIDs is free, sorting the
	// mailbox is not (see search_rate_limit.go).
	if sortCharged(searchCriteria) {
		if err := s.chargeSearch(ctx); err != nil {
			return nil, err
		}
	}

	// The client's numbering holds still until the results are numbered (seqViewMu).
	s.seqViewMu.RLock()
	defer s.seqViewMu.RUnlock()

	// Acquire a read lock to safely get a snapshot of the session tracker.
	acquired, release := s.mutexHelper.AcquireReadLockWithTimeout(ctx)
	if !acquired {
		s.InfoLog("failed to acquire read lock for session tracker")
		return nil, s.internalError("failed to acquire lock for sort")
	}
	if s.selectedMailbox == nil {
		release()
		return nil, s.internalError("no mailbox selected for sort")
	}
	view := s.seqViewLocked()
	searchCriteria = s.decodeSearchCriteriaLocked(view, searchCriteria)
	// The FTS scope is the mailbox OWNER, which for a shared mailbox is not the session
	// account: messages.account_id always carries the owner (server/imap/copy.go passes
	// destMailbox.AccountID, LMTP and delivery resolve the owner likewise). Passing the
	// session account here would make every shared-mailbox body search return nothing.
	selectedMailboxID := s.selectedMailbox.ID
	selectedMailboxOwnerID := s.selectedMailbox.AccountID
	selectedMailboxName := s.selectedMailbox.Name
	// Mailbox size selects the search query shape (see db.ftsCTEThreshold). Only the order
	// of magnitude matters, so the session's cached count is good enough.
	mailboxMessageCount := int(s.currentNumMessages.Load())
	release()

	if view.tracker == nil {
		return nil, s.internalError("no session tracker available for sort")
	}

	if mailboxMessageCount == 0 && len(searchCriteria.SeqNum) > 0 {
		s.InfoLog("skipping SORT because mailbox is empty")
		return &imap.SortData{All: []uint32{}}, nil
	}

	searchCriteria, err := s.withSessionRecent(searchCriteria, selectedMailboxID)
	if err != nil {
		return nil, err
	}

	// Check for context cancellation before database query
	if ctx.Err() != nil {
		return nil, s.internalError("request aborted")
	}

	// Pass both search criteria and sort criteria to the database layer
	// SORT only returns UIDs or sequence numbers, so we can use a high limit (0 = use default MaxSearchResults)
	messages, err := s.server.rdb.SearchMessagesSortedWithRetry(view.context(ctx), selectedMailboxID, selectedMailboxOwnerID, searchCriteria, sortCriteria, 0, mailboxMessageCount, numKind == imapserver.NumKindSeq)
	if errors.Is(err, db.ErrSearchTooManyResults) {
		return nil, s.searchResultLimitError("SORT", "mailbox", selectedMailboxName, "mailbox_messages", mailboxMessageCount)
	}
	if err != nil {
		return nil, s.internalError("failed to sort messages: %v", err)
	}
	if numKind == imapserver.NumKindSeq {
		messages = view.encodeSearchResults(messages)
	}

	// Prepare the sorted list of message numbers (UIDs or sequence numbers)
	var nums []uint32
	for _, msg := range messages {
		if numKind == imapserver.NumKindUID {
			nums = append(nums, uint32(msg.UID))
		} else {
			nums = append(nums, msg.Seq)
		}
	}

	// Create SortData with the results
	sortData := &imap.SortData{}

	// RFC 5267: only return what was requested. go-imap refuses RETURN from a
	// session without ESORT and hands over a plain SORT as RETURN (ALL), so the
	// options say what to return either way.
	var returned *imap.SearchOptions
	if options != nil {
		if options.ReturnCount {
			sortData.Count = uint32(len(nums))
		}
		if options.ReturnMin && len(nums) > 0 {
			sortData.Min = nums[0]
		}
		if options.ReturnMax && len(nums) > 0 {
			sortData.Max = nums[len(nums)-1]
		}
		if options.ReturnAll {
			sortData.All = nums
		}
		returned = &imap.SearchOptions{
			ReturnMin:   options.ReturnMin,
			ReturnMax:   options.ReturnMax,
			ReturnAll:   options.ReturnAll,
			ReturnCount: options.ReturnCount,
		}
	} else {
		// No options from a direct caller: return All, as for a plain SORT.
		sortData.All = nums
	}

	if s.GetCapabilities().Has(imap.CapCondStore) {
		// MIN and MAX are the first and last messages in sort order (RFC 5267 §3.1).
		sortData.ModSeq = returnedModSeq(messages, 0, len(messages)-1, returned)
	}

	return sortData, nil
}
