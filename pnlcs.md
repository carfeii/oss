https://github.com/Panelica/pnlcs/

# Promotion `max_uses` cap can be bypassed with concurrent checkouts (CWE-362)

## Disclosure

 - 23 Nov 2026 - reported via email
 - 9 Dec 2026 - vendor shipped the fix in v1.36.0, [PR #578](https://github.com/Panelica/pnlcs/pull/578): the usage cap is now re-checked in the same statement that records the use
 - 13 Dec 2026 - vendor confirmed the fix and that credit is being added to the 1.36.0 release notes and changelog as "George Chen"

![vendor fix confirmation email](images/pnlcs-fix-confirmation.png)

### Version
Confirmed on v1.30.0 (commit b90fd11beb0bd35053e53e899d9ae599266975e7) and v1.31.0, the then-current latest tagged release, whose relevant code path was byte-identical to v1.30.0's; fixed in v1.36.0.

### CWE
CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')

CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N

## Summary

A promotion code configured with a usage cap (`max_uses`) is validated with a plain, unlocked read of its current `uses` count before the order that spends it is committed. Nothing locks the `Promotion` row between that check and the later increment. Several accounts that each submit a checkout for the same promo code at the same moment can have the code accepted and applied on every one of them, so a coupon meant to be redeemable once is redeemed many times.

## Details

`app/Models/Promotion.php`:
```php
public function isValid(): bool
{
    if ($this->max_uses > 0 && $this->uses >= $this->max_uses) {
        return false;
    }
    ...
}
```

`app/Services/InvoiceGenerationService.php`, `applyPromotion()`:
```php
public function applyPromotion(Invoice $invoice, string $promoCode, bool $continuation = false, ?Order $placingOrder = null): bool
{
    $promo = Promotion::where('code', $promoCode)->first();
    ...
    } elseif (! $promo->isValidFor($invoice->client, $productIds, $placingOrder?->id)) {
        return false;
    }

    return DB::transaction(function () use ($invoice, $promo, $continuation) {
        ...
        if (! $continuation) {
            $promo->increment('uses');
        }
        return true;
    });
}
```

The `Promotion` row is fetched with a plain `->first()` (no `lockForUpdate()`), and `isValidFor()`/`isValid()` run against that in-memory `uses` value before the `DB::transaction` block even opens. The transaction never re-reads or locks the promotion row before incrementing it; it only locks the invoice and the client (for the unrelated account-credit path). Two or more checkout requests for the same code, started close enough together, each read the same `uses` value, each pass `isValid()`, and each then call `$promo->increment('uses')`, an atomic `UPDATE ... SET uses = uses + 1` that is individually safe but that nothing stopped from running once per request instead of being gated at `max_uses`.

This is reached from `app/Services/OrderService.php::processOrder()`, called by `CartService::checkout()` from the ordinary, authenticated customer-facing checkout endpoint (`POST /client/cart/checkout`), not from any admin or API-key-gated route. The only serialization in the checkout path is a per-cart `Cache::lock('checkout-cart-'.$cart->id, ...)` guarding against a double submit of the same cart; it does nothing to serialize two different customers' carts redeeming the same promotion code at the same time.

## Steps To Reproduce

Environment: own throwaway lab built from the v1.30.0 tag's source, MySQL 8, fresh install, no application code changes. A promotion code `RACE1` (`type=percentage`, `value=50`, `max_uses=1`) and several ordinary client accounts, each with its own cart carrying the product and the code applied through `POST /client/cart/promo`.

Control (sequential, not raced): first checkout gets the discount; a second checkout for the same code right after is correctly refused the discount. `Promotion.uses == 1`, `max_uses == 1`.

Exploit (concurrent): eight pre-authenticated client sessions, each already holding the product and the `RACE1` code in its own cart, issued `POST /client/cart/checkout` at the same instant, spread across several application worker processes sharing one database so the requests overlap in the database engine rather than queue up behind a single-threaded dev server:
```
racer0 -> 200 /client/invoices/11   (Promo applied, -$5.00)
racer1 -> 200 /client/invoices/8    (Promo applied, -$5.00)
racer2 -> 200 /client/invoices/12   (Promo applied, -$5.00)
racer3 -> 200 /client/invoices/9    (Promo applied, -$5.00)
racer4 -> 200 /client/invoices/10   (Promo applied, -$5.00)
racer5 -> 200 /client/invoices/14   (no discount)
racer6 -> 200 /client/invoices/13   (no discount)
racer7 -> 200 /client/invoices/15   (no discount)

Promotion.uses == 5, Promotion.max_uses == 1
```
Five of eight concurrent checkouts got the discount against a code whose limit was one use. A second trial at a different concurrency level (four fresh accounts, all four concurrent) also overran the cap, all four landing the discount against `max_uses = 1`.

## Impact

A promotion code with a configured usage cap can be redeemed an arbitrary number of times beyond its cap by any set of ordinary, authenticated customer accounts that place orders carrying the same code at the same time, with no elevated privilege and no race-specific tooling beyond issuing several ordinary checkout requests at once. Each over-the-cap redemption produces an invoice with the discount line applied, directly reducing revenue a merchant configured the cap to protect (for example, a "first N customers" promotion, or a one-per-affiliate-link code).

Suggested fix: hold a row lock on the `Promotion` (for example, re-fetch it with `lockForUpdate()`) inside the same database transaction that performs the final `isValid()`/`max_uses` check and the `uses` increment, the same way `InvoiceService::applyCredit()` in this codebase already locks the `Invoice` and `Client` rows it reads and mutates together. Equivalently, enforce the cap with a single atomic, conditional update (for example, `UPDATE promotions SET uses = uses + 1 WHERE id = ? AND (max_uses = 0 OR uses < max_uses)`) and only treat the promotion as applied when that update affects a row.
