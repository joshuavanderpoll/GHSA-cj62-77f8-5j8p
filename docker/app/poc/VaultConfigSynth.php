<?php

namespace App\Poc;

use Livewire\Mechanisms\HandleComponents\Synthesizers\Synth;

// The vulnerable-pattern synth. Same shape as ScalarFriendlyThingSynth, the fixture
// in Livewire's own regression test for this fix (src/Mechanisms/HandleSynths/UnitTest.php
// at v4.4.14). It stores its child array as-is and never runs a child callback, so
// nested data keeps whatever shape the user sent. In 4.4.13
// getMetaForPath() walks into that opaque data and can mistake a nested array for
// synthesizer metadata. hydrate() takes only ($value, $meta): no child param, so
// the 4.4.14 hydratesChildren() check classes it as non-child-hydrating and stops
// the walk. That difference is the whole patch.
class VaultConfigSynth extends Synth
{
    public static $key = 'vault';

    public static function match($target)
    {
        return $target instanceof VaultConfig;
    }

    public function dehydrate($target)
    {
        return [$target->items, []];
    }

    public function hydrate($value, $meta)
    {
        return new VaultConfig(is_array($value) ? $value : []);
    }

    public function get(&$target, $key)
    {
        return $target->items[$key] ?? null;
    }

    public function set(&$target, $key, $value)
    {
        if (is_object($value)) {
            return;
        }

        $target->items[$key] = $value;
    }

    public function unset(&$target, $key)
    {
        unset($target->items[$key]);
    }
}
