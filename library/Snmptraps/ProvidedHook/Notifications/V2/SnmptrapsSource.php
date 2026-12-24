<?php

namespace Icinga\Module\Snmptraps\ProvidedHook\Notifications\V2;

use ArrayIterator;
use Icinga\Module\Notifications\Hook\V2\SourceHook;
use Icinga\Module\Snmptraps\Backend\TrapBackend;
use ipl\Html\Attributes;
use ipl\Html\HtmlElement;
use ipl\Html\Text;
use ipl\Html\ValidHtml;
use ipl\I18n\Translation;
use ipl\Stdlib\Filter\Chain;
use ipl\Stdlib\Filter\Condition;
use ipl\Web\Control\SearchBar\SearchException;
use ipl\Web\Url;
use ipl\Web\Widget\Icon;
use ipl\Web\Widget\Link;
use ipl\Web\Widget\StateBall;
use Throwable;
use Traversable;

class SnmptrapsSource implements SourceHook
{
    use Translation;

    private array $allowedColumns = [];

    public function __construct()
    {
        $this->allowedColumns = [
            'event_type'       => $this->translate('Event Type'),
            'host_name'        => $this->translate('Host Name'),
            'host_address'     => $this->translate('Host Address'),
            'trap_name'        => $this->translate('Trap Name'),
            'trap_oid'         => $this->translate('Trap OID'),
            'severity'         => $this->translate('Severity'),
            'community'        => $this->translate('Community'),
            'snmp_version'     => $this->translate('SNMP Version'),
            'snmptrap_rule_id' => $this->translate('Rule ID'),
        ];
    }

    public function getSourceLabel(): string
    {
        return 'SNMP Traps';
    }

    public function getSourceIcon(): Icon
    {
        return new Icon('network-wired');
    }

    public function assertValidCondition(Condition $condition): void
    {
        if (! isset($this->allowedColumns[$condition->getColumn()])) {
            throw new SearchException(sprintf(
                $this->translate('"%s" is not a valid filter column'),
                $condition->getColumn()
            ));
        }
    }

    public function enrichCondition(Condition $condition): void
    {
        $col = $condition->getColumn();
        if (isset($this->allowedColumns[$col])) {
            $condition->metaData()->set('columnLabel', $this->allowedColumns[$col]);
        }
    }

    public function getJsonPaths(string ...$columns): array
    {
        $paths = [];
        foreach ($columns as $col) {
            $paths[$col] = [$col];
        }
        return $paths;
    }

    public function getEventTypes(): array
    {
        return ['trap' => $this->translate('Trap Received')];
    }

    public function getValueSuggestions(string $column, string $searchTerm, Chain $searchFilter): Traversable
    {
        // Completer.js wraps the search term in wildcards (e.g. '' -> '*', 'foo' -> '*foo*')
        $needle = trim($searchTerm, '*');

        $staticValues = match ($column) {
            'event_type'   => ['trap'],
            'severity'     => ['debug', 'info', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency'],
            'snmp_version' => ['1', '2', '3'],
            default        => null,
        };

        if ($staticValues !== null) {
            $result = [];
            foreach ($staticValues as $v) {
                if ($needle === '' || stripos($v, $needle) !== false) {
                    $result[] = ['search' => $v, 'label' => $v];
                }
            }
            return new ArrayIterator($result);
        }

        // Dynamic values from the traps DB for free-text columns
        $dbColumn = match ($column) {
            'host_name', 'host_address', 'trap_name', 'trap_oid', 'community' => $column,
            default => null,
        };

        if ($dbColumn === null) {
            return new ArrayIterator([]);
        }

        try {
            $db = TrapBackend::fromConfig()->getDb();
            $select = $db->select()
                ->distinct()
                ->from('snmptrap', [$dbColumn])
                ->where("{$dbColumn} IS NOT NULL");
            if ($needle !== '') {
                $select->where("{$dbColumn} LIKE ?", '%' . $needle . '%');
            }
            $select->order($dbColumn)->limit(50);

            $result = [];
            foreach ($db->fetchCol($select) as $v) {
                $result[] = ['search' => $v, 'label' => $v];
            }
            return new ArrayIterator($result);
        } catch (Throwable) {
            return new ArrayIterator([]);
        }
    }

    public function getColumnSuggestions(string $searchTerm): Traversable
    {
        $needle = trim($searchTerm, '*');
        $result = [];
        foreach ($this->allowedColumns as $col => $label) {
            if ($needle === ''
                || stripos($col, $needle) !== false
                || stripos($label, $needle) !== false
            ) {
                $result[] = ['search' => $col, 'label' => $label, 'group' => null];
            }
        }
        return new ArrayIterator($result);
    }

    public function createObjectLink(array $idTags): ?ValidHtml
    {
        $hostAddress = $idTags['host_address'] ?? null;
        if ($hostAddress === null) return null;

        try {
            $db = TrapBackend::fromConfig()->getDb();

            $select = $db->select()
                ->from('snmptrap', ['id', 'severity', 'trap_name', 'trap_oid', 'message', 'host_name', 'host_address'])
                ->where('host_address = ?', $hostAddress)
                ->order('received_at DESC')
                ->limit(1);

            $trapName = $idTags['trap_name'] ?? null;
            if ($trapName !== null && $trapName !== '') {
                $select->where('trap_name = ?', $trapName);
            }

            $row = $db->fetchRow($select);
            if ($row === false) return null;

            $sev        = (string)($row['severity'] ?? 'info');
            $stateClass = in_array($sev, ['debug', 'info', 'notice'], true) ? 'ok'
                        : ($sev === 'warning' ? 'warning' : 'critical');

            $trapId = (int)$row['id'];
            $hname  = (string)($row['host_name'] ?? $row['host_address'] ?? $hostAddress);
            $tname  = (string)($row['trap_name'] ?? $row['trap_oid'] ?? 'SNMP Trap');
            $output = rtrim(strtok((string)($row['message'] ?? ''), "\n"));
            if ($output === '') $output = $tname;

            $subjectLink = new Link(
                $tname,
                Url::fromPath('snmptraps/event/show', ['id' => $trapId]),
                ['class' => 'subject']
            );
            $hostLink = new Link(
                $hname,
                Url::fromPath('snmptraps/event', ['host_address' => $hostAddress]),
                ['class' => 'subject']
            );

            return $this->buildCard($stateClass, strtoupper($sev), $subjectLink, $hostLink, $output);
        } catch (Throwable) {
            return null;
        }
    }

    private function buildCard(
        string $stateClass, string $stateLabel,
        Link $subjectLink, Link $hostLink, string $output
    ): HtmlElement {
        $titleEl = new HtmlElement('div', Attributes::create(['class' => 'title']));
        $titleEl->addHtml(
            $subjectLink,
            Text::create(' ' . $this->translate('on') . ' '),
            $hostLink,
            Text::create(' is '),
            new HtmlElement('span', Attributes::create(['class' => 'state-text']), Text::create($stateLabel))
        );

        $visual = new HtmlElement('div', Attributes::create(['class' => 'visual']),
            new StateBall($stateClass, StateBall::SIZE_BIG)
        );
        $main = new HtmlElement('div', Attributes::create(['class' => 'main']),
            new HtmlElement('header', null,
                $titleEl,
                new HtmlElement('section', Attributes::create(['class' => 'caption']), Text::create($output))
            )
        );

        return new HtmlElement(
            'div',
            Attributes::create(['class' => ['item-layout', 'minimal-item-layout']]),
            $visual,
            $main
        );
    }
}
