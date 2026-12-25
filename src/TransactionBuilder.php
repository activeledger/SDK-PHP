<?php

declare(strict_types=1);

namespace Activeledger;

/**
 * Builds an ordinary transaction.
 *
 * The signature covers `JSON.stringify($tx)`, so keys are written in
 * JavaScript's order: array-index keys first, then insertion order. See
 * CanonicalJson.
 */
final class TransactionBuilder
{
    private ?string $namespace = null;
    private ?string $contract = null;
    private ?string $entry = null;

    /** @var array<string, mixed> */
    private array $inputs = [];

    /** @var array<string, mixed> */
    private array $outputs = [];

    /** @var array<string, string> */
    private array $readonly = [];

    /** @var array<string, Signer> */
    private array $signers = [];

    private ?string $expire = null;
    private bool $leader = false;
    private ?string $territoriality = null;

    public function namespace(string $value): self
    {
        $this->namespace = $value;
        return $this;
    }

    public function contract(string $value): self
    {
        $this->contract = $value;
        return $this;
    }

    /** Sets `$entry`, the contract entry point. Omitted when not set. */
    public function entry(string $value): self
    {
        $this->entry = $value;
        return $this;
    }

    /**
     * Adds an input stream, its signing key and any payload fields.
     *
     * @param array<string, mixed> $payload
     */
    public function input(string $streamId, Signer $signer, array $payload = []): self
    {
        $this->inputs[$streamId] = $payload === [] ? CanonicalJson::object() : $payload;
        $this->signers[$streamId] = $signer;
        return $this;
    }

    /**
     * @param array<string, mixed> $payload
     */
    public function output(string $streamId, array $payload = []): self
    {
        $this->outputs[$streamId] = $payload === [] ? CanonicalJson::object() : $payload;
        return $this;
    }

    /**
     * Adds a stream to `$r`, the read-only set.
     *
     * The contract receives the named streams and can hand values back with
     * `returnToRemote`. To read a stream without a transaction, a node also
     * serves `POST /a/stream` (documents by id) and `GET /a/status`.
     */
    public function readonly(string $label, string $streamId): self
    {
        $this->readonly[$label] = $streamId;
        return $this;
    }

    /**
     * Sets `$tx.$expire`: nodes refuse the transaction after `$when`.
     *
     * Set it on anything you might retry. With `$expire` set, sending the
     * same signed transaction again is refused with `Transaction Exists`
     * instead of running it twice. Written as an ISO 8601 UTC string with
     * milliseconds, as JavaScript's `toISOString` writes it.
     */
    public function expire(\DateTimeInterface $when): self
    {
        $this->expire = \DateTimeImmutable::createFromInterface($when)
            ->setTimezone(new \DateTimeZone('UTC'))
            ->format('Y-m-d\TH:i:s.v\Z');
        return $this;
    }

    /** Sets `$tx.$leader` to ask for leader mode. It is part of what is signed. */
    public function leader(bool $value = true): self
    {
        $this->leader = $value;
        return $this;
    }

    /**
     * Sets `$territoriality` on the envelope: the node that writes first. It
     * is outside `$tx`, so it is not signed. The node refuses a transaction
     * that has both this and `$tx.$leader`, so build() throws for the pair.
     */
    public function territoriality(?string $node): self
    {
        $this->territoriality = $node;
        return $this;
    }

    /**
     * Signs and returns the transaction.
     *
     * @throws \LogicException when namespace, contract or any input is
     *         missing, or a `$stream` in `$i` or `$o` is not a string
     */
    public function build(): Transaction
    {
        if ($this->namespace === null) {
            throw new \LogicException('namespace is required');
        }
        if ($this->contract === null || $this->contract === '') {
            throw new \LogicException('contract is required');
        }
        if ($this->signers === []) {
            throw new \LogicException('at least one input with a signing key is required');
        }
        foreach (['$i' => $this->inputs, '$o' => $this->outputs] as $section => $streams) {
            foreach ($streams as $label => $payload) {
                // The node treats a null $stream as not set.
                if (is_array($payload) && isset($payload['$stream']) && !is_string($payload['$stream'])) {
                    throw new \LogicException("\$stream in $section \"$label\" must be a string");
                }
            }
        }

        $body = [];
        if ($this->entry !== null) {
            $body['$entry'] = $this->entry;
        }
        $body['$namespace'] = $this->namespace;
        $body['$contract'] = $this->contract;
        $body['$i'] = $this->inputs;

        if ($this->outputs !== []) {
            $body['$o'] = $this->outputs;
        }
        if ($this->readonly !== []) {
            $body['$r'] = $this->readonly;
        }
        if ($this->expire !== null) {
            $body['$expire'] = $this->expire;
        }
        if ($this->leader) {
            $body['$leader'] = true;
        }
        // The node tests truthiness, so an empty node id is not "set".
        if ($this->leader && $this->territoriality !== null && $this->territoriality !== '') {
            throw new \LogicException('$tx.$leader cannot be combined with $territoriality: the node refuses the pair');
        }

        $message = CanonicalJson::bytes($body);

        $sigs = [];
        foreach ($this->signers as $label => $signer) {
            $sigs[$label] = base64_encode($signer->sign($message));
        }

        return new Transaction($body, $sigs, false, $this->territoriality);
    }
}
