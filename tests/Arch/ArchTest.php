<?php

arch()->preset()->php();

arch()->preset()->security();

arch()->expect('LumenSistemas\Coffer')->toUseStrictTypes();

arch('all package classes are final')
    ->expect('LumenSistemas\Coffer')
    ->classes()
    ->toBeFinal();
