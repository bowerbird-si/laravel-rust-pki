<?php

declare(strict_types=1);

// Runs every case in ../cases/*.json through spomky-labs/pki-framework 1.7.0 and
// writes deterministic JSON fixtures to ../fixtures/<group>.json.

require __DIR__ . '/vendor/autoload.php';

use SpomkyLabs\Pki\ASN1\Component\Identifier;
use SpomkyLabs\Pki\ASN1\Element;
use SpomkyLabs\Pki\ASN1\Type\Constructed\ConstructedString;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Sequence;
use SpomkyLabs\Pki\ASN1\Type\Constructed\Set;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BitString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\BMPString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Boolean;
use SpomkyLabs\Pki\ASN1\Type\Primitive\CharacterString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Enumerated;
use SpomkyLabs\Pki\ASN1\Type\Primitive\EOC;
use SpomkyLabs\Pki\ASN1\Type\Primitive\GeneralizedTime;
use SpomkyLabs\Pki\ASN1\Type\Primitive\GeneralString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\GraphicString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\IA5String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Integer;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NullType;
use SpomkyLabs\Pki\ASN1\Type\Primitive\NumericString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectDescriptor;
use SpomkyLabs\Pki\ASN1\Type\Primitive\ObjectIdentifier;
use SpomkyLabs\Pki\ASN1\Type\Primitive\OctetString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\PrintableString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\Real;
use SpomkyLabs\Pki\ASN1\Type\Primitive\RelativeOID;
use SpomkyLabs\Pki\ASN1\Type\Primitive\T61String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UniversalString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTCTime;
use SpomkyLabs\Pki\ASN1\Type\Primitive\UTF8String;
use SpomkyLabs\Pki\ASN1\Type\Primitive\VideotexString;
use SpomkyLabs\Pki\ASN1\Type\Primitive\VisibleString;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ExplicitlyTaggedType;
use SpomkyLabs\Pki\ASN1\Type\Tagged\ImplicitlyTaggedType;
use SpomkyLabs\Pki\ASN1\Type\TaggedType;
use SpomkyLabs\Pki\ASN1\Type\UnspecifiedType;
use SpomkyLabs\Pki\ASN1\Util\Flags;
use SpomkyLabs\Pki\CryptoBridge\Crypto;
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\CryptoEncoding\PEMBundle;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\ECPublicKeyAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\Ed25519AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\Ed448AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Asymmetric\RSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Cipher\BlockCipherAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Cipher\CipherAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Cipher\RC2CBCAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Feature\SignatureAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA1AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA224AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA256AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA384AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\ECDSAWithSHA512AlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\MD5WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA1WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA224WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA256WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA384WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\Signature\SHA512WithRSAEncryptionAlgorithmIdentifier;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\EC\ECPrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\EC\ECPublicKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\OneAsymmetricKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PrivateKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\PublicKeyInfo;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\RSA\RSAPrivateKey;
use SpomkyLabs\Pki\CryptoTypes\Asymmetric\RSA\RSAPublicKey;
use SpomkyLabs\Pki\CryptoTypes\Signature\ECSignature;
use SpomkyLabs\Pki\CryptoTypes\Signature\Signature;
use SpomkyLabs\Pki\X501\ASN1\Name;
use SpomkyLabs\Pki\X501\DN\DNParser;
use SpomkyLabs\Pki\X501\StringPrep\StringPreparer;
use SpomkyLabs\Pki\X509\AttributeCertificate\AttributeCertificate;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\ACValidationConfig;
use SpomkyLabs\Pki\X509\AttributeCertificate\Validation\ACValidator;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\CertificateBundle;
use SpomkyLabs\Pki\X509\Certificate\CertificateChain;
use SpomkyLabs\Pki\X509\Certificate\Extension\AAControlsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\AuthorityInformationAccessExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\AuthorityKeyIdentifierExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\BasicConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePoliciesExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePolicy\CPSQualifier;
use SpomkyLabs\Pki\X509\Certificate\Extension\CertificatePolicy\UserNoticeQualifier;
use SpomkyLabs\Pki\X509\Certificate\Extension\CRLDistributionPointsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\DistributionPoint\FullName;
use SpomkyLabs\Pki\X509\Certificate\Extension\DistributionPoint\RelativeName;
use SpomkyLabs\Pki\X509\Certificate\Extension\ExtendedKeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\Extension;
use SpomkyLabs\Pki\X509\Certificate\Extension\InhibitAnyPolicyExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\IssuerAlternativeNameExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\KeyUsageExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\NameConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\NoRevocationAvailableExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\PolicyConstraintsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\PolicyMappingsExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\SubjectAlternativeNameExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\SubjectDirectoryAttributesExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\SubjectInformationAccessExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\SubjectKeyIdentifierExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\Target\Target;
use SpomkyLabs\Pki\X509\Certificate\Extension\Target\TargetGroup;
use SpomkyLabs\Pki\X509\Certificate\Extension\Target\TargetName;
use SpomkyLabs\Pki\X509\Certificate\Extension\TargetInformationExtension;
use SpomkyLabs\Pki\X509\Certificate\Extension\UnknownExtension;
use SpomkyLabs\Pki\X509\Certificate\Extensions;
use SpomkyLabs\Pki\X509\Certificate\TBSCertificate;
use SpomkyLabs\Pki\X509\Certificate\Validity;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\PathBuilding\CertificationPathBuilder;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequest;
use SpomkyLabs\Pki\X509\CertificationRequest\CertificationRequestInfo;
use SpomkyLabs\Pki\X509\GeneralName\DNSName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralName;
use SpomkyLabs\Pki\X509\GeneralName\GeneralNames;
use SpomkyLabs\Pki\X509\GeneralName\UniformResourceIdentifier;

date_default_timezone_set('UTC');

$casesDir = dirname(__DIR__) . '/cases';
$outDir = dirname(__DIR__) . '/fixtures';
@mkdir($outDir, 0o755, true);

$installed = json_decode((string) file_get_contents(__DIR__ . '/vendor/composer/installed.json'), true, flags: JSON_THROW_ON_ERROR);
$versions = [];
foreach ($installed['packages'] ?? $installed as $package) {
    $versions[$package['name']] = $package['version'];
}
ksort($versions);

$caseFiles = glob($casesDir . '/*.json') ?: [];
sort($caseFiles);
$totalCases = 0;

foreach ($caseFiles as $file) {
    $group = basename($file, '.json');
    $spec = json_decode((string) file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
    $out = [];
    foreach ($spec['cases'] as $case) {
        $entry = $case;
        $entry['out'] = runCase($case);
        $out[] = $entry;
        ++$totalCases;
    }
    $fixture = [
        'format_version' => 1,
        'generated_by' => [
            'generator' => 'conformance/php/generate.php',
            'php' => PHP_VERSION,
            'packages' => $versions,
        ],
        'group' => $group,
        'cases' => $out,
    ];
    file_put_contents(
        "$outDir/$group.json",
        json_encode($fixture, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) . "\n"
    );
}

fwrite(STDOUT, "Generated {$totalCases} fixture cases across " . count($caseFiles) . " groups.\n");

/** @param array<string, mixed> $case */
function runCase(array $case): array
{
    $prevDepth = Element::maxNestingDepth();
    try {
        $res = dispatch($case);
        return ['ok' => true] + $res;
    } catch (Throwable $e) {
        return [
            'ok' => false,
            'error' => [
                'type' => (new ReflectionClass($e))->getShortName(),
                'message' => $e->getMessage(),
            ],
        ];
    } finally {
        Element::setMaxNestingDepth($prevDepth);
    }
}

/** @param array<string, mixed> $case */
function dispatch(array $case): array
{
    return match ($case['op']) {
        'host_match' => ['matches' => \SpomkyLabs\Pki\X509\Certificate\HostNameMatcher::create()
            ->withLegacyCommonNameFallback($case['legacy'])
            ->matches(Certificate::fromDER(base64_decode($case['cert_der'], true)), $case['host'])],
        'pss_verify' => opPssVerify($case),
        'asn1_decode' => opAsn1Decode($case),
        'asn1_encode' => opAsn1Encode($case),
        'asn1_set_sort' => opAsn1SetSort($case),
        'asn1_flags' => opAsn1Flags($case),
        'asn1_real_parse' => opAsn1RealParse($case),
        'pem_parse' => opPemParse($case),
        'pem_bundle_parse' => opPemBundleParse($case),
        'algo_decode' => opAlgoDecode($case),
        'spki_decode' => opSpkiDecode($case),
        'pkcs8_decode' => opPkcs8Decode($case),
        'signature_decode' => opSignatureDecode($case),
        'crypto_sign' => opCryptoSign($case),
        'crypto_verify' => opCryptoVerify($case),
        'crypto_cipher' => opCryptoCipher($case),
        'dn_parse' => opDnParse($case),
        'dn_escape' => opDnEscape($case),
        'name_equals' => opNameEquals($case),
        'stringprep' => opStringPrep($case),
        'general_name_decode' => opGeneralNameDecode($case),
        'extension_decode' => opExtensionDecode($case),
        'cert_decode' => opCertDecode($case),
        'cert_sign' => opCertSign($case),
        'cert_bundle' => opCertBundle($case),
        'csr_decode_verify' => opCsrDecodeVerify($case),
        'csr_sign' => opCsrSign($case),
        'tbs_from_csr' => opTbsFromCsr($case),
        'ac_decode_verify' => opAcDecodeVerify($case),
        'ac_validate' => opAcValidate($case),
        'path_build' => opPathBuild($case),
        'path_validate' => opPathValidate($case),
        default => throw new InvalidArgumentException("Unknown op: {$case['op']}"),
    };
}

function hexToBinStrict(string $hex): string
{
    $bin = hex2bin($hex);
    if ($bin === false) {
        throw new InvalidArgumentException("Invalid hex string");
    }
    return $bin;
}

function sigAlgoFromOid(string $oid): SignatureAlgorithmIdentifier
{
    return match ($oid) {
        AlgorithmIdentifier::OID_MD5_WITH_RSA_ENCRYPTION => MD5WithRSAEncryptionAlgorithmIdentifier::create(),
        AlgorithmIdentifier::OID_SHA1_WITH_RSA_ENCRYPTION => SHA1WithRSAEncryptionAlgorithmIdentifier::create(),
        AlgorithmIdentifier::OID_SHA224_WITH_RSA_ENCRYPTION => SHA224WithRSAEncryptionAlgorithmIdentifier::create(),
        AlgorithmIdentifier::OID_SHA256_WITH_RSA_ENCRYPTION => SHA256WithRSAEncryptionAlgorithmIdentifier::create(),
        AlgorithmIdentifier::OID_SHA384_WITH_RSA_ENCRYPTION => SHA384WithRSAEncryptionAlgorithmIdentifier::create(),
        AlgorithmIdentifier::OID_SHA512_WITH_RSA_ENCRYPTION => SHA512WithRSAEncryptionAlgorithmIdentifier::create(),
        AlgorithmIdentifier::OID_ECDSA_WITH_SHA1 => ECDSAWithSHA1AlgorithmIdentifier::create(),
        AlgorithmIdentifier::OID_ECDSA_WITH_SHA224 => ECDSAWithSHA224AlgorithmIdentifier::create(),
        AlgorithmIdentifier::OID_ECDSA_WITH_SHA256 => ECDSAWithSHA256AlgorithmIdentifier::create(),
        AlgorithmIdentifier::OID_ECDSA_WITH_SHA384 => ECDSAWithSHA384AlgorithmIdentifier::create(),
        AlgorithmIdentifier::OID_ECDSA_WITH_SHA512 => ECDSAWithSHA512AlgorithmIdentifier::create(),
        AlgorithmIdentifier::OID_ED25519 => Ed25519AlgorithmIdentifier::create(),
        AlgorithmIdentifier::OID_ED448 => Ed448AlgorithmIdentifier::create(),
        default => throw new InvalidArgumentException("Unsupported signature algo OID: {$oid}"),
    };
}

function serializeElement(Element $el): array
{
    $base = [
        'class' => $el->typeClass(),
        'constructed' => $el->isConstructed(),
        'tag' => $el->tag(),
        'indefinite' => $el->hasIndefiniteLength(),
    ];

    if ($el instanceof TaggedType) {
        $base['kind'] = 'tagged';
        $base['der_hex'] = bin2hex($el->toDER());
        if ($el->isConstructed()) {
            try {
                $base['explicit'] = serializeElement($el->asExplicit()->asElement());
            } catch (Throwable) {
                // Not valid explicit wrapper (e.g. implicit constructed)
            }
        }
        return $base;
    }

    if ($el instanceof Sequence) {
        $base['kind'] = 'sequence';
        $base['elements'] = array_map(
            static fn (UnspecifiedType $u): array => serializeElement($u->asElement()),
            $el->elements()
        );
        return $base;
    }
    if ($el instanceof Set) {
        $base['kind'] = 'set';
        $base['elements'] = array_map(
            static fn (UnspecifiedType $u): array => serializeElement($u->asElement()),
            $el->elements()
        );
        return $base;
    }
    if ($el instanceof ConstructedString) {
        $base['kind'] = 'constructed_string';
        $base['string_hex'] = bin2hex($el->string());
        $base['parts'] = count($el);
        return $base;
    }
    if ($el instanceof Boolean) {
        $base['kind'] = 'boolean';
        $base['value'] = $el->value();
        return $base;
    }
    if ($el instanceof Enumerated) {
        $base['kind'] = 'enumerated';
        $base['value'] = $el->number();
        return $base;
    }
    if ($el instanceof Integer) {
        $base['kind'] = 'integer';
        $base['value'] = $el->number();
        return $base;
    }
    if ($el instanceof BitString) {
        $base['kind'] = 'bit_string';
        $base['bytes_hex'] = bin2hex($el->string());
        $base['unused_bits'] = $el->unusedBits();
        $base['num_bits'] = $el->numBits();
        return $base;
    }
    if ($el instanceof OctetString) {
        $base['kind'] = 'octet_string';
        $base['bytes_hex'] = bin2hex($el->string());
        return $base;
    }
    if ($el instanceof NullType) {
        $base['kind'] = 'null';
        return $base;
    }
    if ($el instanceof EOC) {
        $base['kind'] = 'eoc';
        return $base;
    }
    if ($el instanceof ObjectIdentifier) {
        $base['kind'] = 'oid';
        $base['oid'] = $el->oid();
        return $base;
    }
    if ($el instanceof RelativeOID) {
        $base['kind'] = 'relative_oid';
        $base['oid'] = $el->oid();
        return $base;
    }
    if ($el instanceof Real) {
        $base['kind'] = 'real';
        $base['mantissa'] = $el->mantissa()->base10();
        $base['exponent'] = $el->exponent()->base10();
        $base['base'] = $el->base();
        try {
            $base['nr3'] = $el->nr3Val();
        } catch (Throwable) {
            $base['nr3'] = null;
        }
        return $base;
    }
    if ($el instanceof UTCTime) {
        $base['kind'] = 'utc_time';
        $base['iso'] = $el->dateTime()->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z');
        return $base;
    }
    if ($el instanceof GeneralizedTime) {
        $dt = $el->dateTime()->setTimezone(new DateTimeZone('UTC'));
        $frac = rtrim($dt->format('u'), '0');
        $base['kind'] = 'generalized_time';
        $base['iso'] = $frac === '' ? $dt->format('Y-m-d\TH:i:s\Z') : $dt->format('Y-m-d\TH:i:s.') . $frac . 'Z';
        return $base;
    }
    $base['kind'] = 'string';
    $base['bytes_hex'] = bin2hex($el->string());
    if (preg_match('//u', $el->string()) === 1) {
        $base['text'] = $el->string();
    }
    return $base;
}

function buildElement(array $spec): Element
{
    return match ($spec['kind']) {
        'eoc' => EOC::create(),
        'boolean' => Boolean::create((bool) $spec['value']),
        'integer' => Integer::create((string) $spec['value']),
        'enumerated' => Enumerated::create((string) $spec['value']),
        'bit_string' => BitString::create(hexToBinStrict((string) $spec['bytes_hex']), (int) ($spec['unused_bits'] ?? 0)),
        'octet_string' => OctetString::create(hexToBinStrict((string) $spec['bytes_hex'])),
        'null' => NullType::create(),
        'oid' => ObjectIdentifier::create((string) $spec['oid']),
        'relative_oid' => RelativeOID::create((string) $spec['oid']),
        'real' => isset($spec['from_string'])
            ? Real::fromString((string) $spec['from_string'])
            : Real::create((string) $spec['mantissa'], (string) $spec['exponent'], (int) ($spec['base'] ?? 10)),
        'utf8_string' => UTF8String::create((string) $spec['value']),
        'numeric_string' => NumericString::create((string) $spec['value']),
        'printable_string' => PrintableString::create((string) $spec['value']),
        'ia5_string' => IA5String::create((string) $spec['value']),
        'visible_string' => VisibleString::create((string) $spec['value']),
        'bmp_string' => BMPString::create(hexToBinStrict((string) $spec['bytes_hex'])),
        'universal_string' => UniversalString::create(hexToBinStrict((string) $spec['bytes_hex'])),
        't61_string' => T61String::create(hexToBinStrict((string) $spec['bytes_hex'])),
        'videotex_string' => VideotexString::create((string) $spec['value']),
        'graphic_string' => GraphicString::create((string) $spec['value']),
        'general_string' => GeneralString::create((string) $spec['value']),
        'character_string' => CharacterString::create((string) $spec['value']),
        'object_descriptor' => ObjectDescriptor::create((string) $spec['value']),
        'utc_time' => UTCTime::fromString((string) $spec['value']),
        'generalized_time' => GeneralizedTime::fromString((string) $spec['value']),
        'sequence' => Sequence::create(...array_map(buildElement(...), $spec['elements'])),
        'set' => Set::create(...array_map(buildElement(...), $spec['elements'])),
        'explicit_tag' => ExplicitlyTaggedType::create(
            (int) $spec['tag'],
            buildElement($spec['inner']),
            (int) ($spec['class'] ?? Identifier::CLASS_CONTEXT_SPECIFIC)
        ),
        'implicit_tag' => ImplicitlyTaggedType::create(
            (int) $spec['tag'],
            buildElement($spec['inner']),
            (int) ($spec['class'] ?? Identifier::CLASS_CONTEXT_SPECIFIC)
        ),
        default => throw new InvalidArgumentException("Unknown element kind: {$spec['kind']}"),
    };
}

function opAsn1Decode(array $case): array
{
    if (isset($case['max_nesting_depth'])) {
        Element::setMaxNestingDepth((int) $case['max_nesting_depth']);
    }
    $bytes = hexToBinStrict((string) $case['der_hex']);
    $offset = 0;
    $el = Element::fromDER($bytes, $offset);
    return [
        'consumed' => $offset,
        'element' => serializeElement($el),
        'der_hex' => bin2hex($el->toDER()),
    ];
}

function opAsn1Encode(array $case): array
{
    $el = buildElement($case['spec']);
    return ['der_hex' => bin2hex($el->toDER())];
}

function opAsn1SetSort(array $case): array
{
    $set = Set::fromDER(hexToBinStrict((string) $case['der_hex']));
    $sorted = match ($case['mode']) {
        'set' => $set->sortedSet(),
        'set_of' => $set->sortedSetOf(),
        default => throw new InvalidArgumentException("Unknown set sort mode"),
    };
    return ['der_hex' => bin2hex($sorted->toDER())];
}

function opAsn1Flags(array $case): array
{
    $bs = BitString::create(hexToBinStrict((string) $case['bytes_hex']), (int) ($case['unused_bits'] ?? 0));
    $flags = Flags::fromBitString($bs, (int) $case['width']);
    $tests = [];
    foreach ($case['test_indices'] as $idx) {
        $tests[] = $flags->test((int) $idx);
    }
    return [
        'number' => $flags->number(),
        'tests' => $tests,
        'roundtrip_der_hex' => bin2hex($flags->bitString()->toDER()),
    ];
}

function opAsn1RealParse(array $case): array
{
    if (isset($case['from_string'])) {
        $real = Real::fromString((string) $case['from_string']);
    } elseif (isset($case['from_float'])) {
        $val = match ($case['from_float']) {
            'inf' => INF,
            '-inf' => -INF,
            default => (float) $case['from_float'],
        };
        $real = Real::fromFloat($val);
    } else {
        $real = Real::fromDER(hexToBinStrict((string) $case['der_hex']));
    }
    try {
        $nr3 = $real->nr3Val();
    } catch (Throwable) {
        $nr3 = null;
    }
    return [
        'mantissa' => $real->mantissa()->base10(),
        'exponent' => $real->exponent()->base10(),
        'base' => $real->base(),
        'nr3' => $nr3,
        'der_hex' => bin2hex($real->toDER()),
    ];
}

function opPemParse(array $case): array
{
    $pem = PEM::fromString((string) $case['pem']);
    return [
        'type' => $pem->type(),
        'data_hex' => bin2hex($pem->data()),
        'reencoded' => $pem->string(),
    ];
}

function opPemBundleParse(array $case): array
{
    $bundle = PEMBundle::fromString((string) $case['pem']);
    $items = [];
    foreach ($bundle->all() as $pem) {
        $items[] = [
            'type' => $pem->type(),
            'data_hex' => bin2hex($pem->data()),
        ];
    }
    return [
        'count' => count($bundle),
        'items' => $items,
        'reencoded' => $bundle->string(),
    ];
}

function opAlgoDecode(array $case): array
{
    $seq = Sequence::fromDER(hexToBinStrict((string) $case['der_hex']));
    $algo = AlgorithmIdentifier::fromASN1($seq);
    $res = [
        'oid' => $algo->oid(),
        'name' => $algo->name(),
        'class' => (new ReflectionClass($algo))->getShortName(),
        'der_hex' => bin2hex($algo->toASN1()->toDER()),
    ];
    if ($algo instanceof ECPublicKeyAlgorithmIdentifier) {
        $res['named_curve'] = $algo->namedCurve();
    }
    if ($algo instanceof CipherAlgorithmIdentifier) {
        $res['key_size'] = $algo->keySize();
        $res['iv_size'] = $algo->ivSize();
        $res['iv_hex'] = bin2hex($algo->initializationVector());
    }
    if ($algo instanceof BlockCipherAlgorithmIdentifier) {
        $res['block_size'] = $algo->blockSize();
    }
    if ($algo instanceof RC2CBCAlgorithmIdentifier) {
        $res['effective_key_bits'] = $algo->effectiveKeyBits();
    }
    if ($algo instanceof SignatureAlgorithmIdentifier) {
        $res['supports_rsa'] = $algo->supportsKeyAlgorithm(RSAEncryptionAlgorithmIdentifier::create());
        $res['supports_ec'] = $algo->supportsKeyAlgorithm(ECPublicKeyAlgorithmIdentifier::create(ECPublicKeyAlgorithmIdentifier::CURVE_PRIME256V1));
        $res['supports_ed25519'] = $algo->supportsKeyAlgorithm(Ed25519AlgorithmIdentifier::create());
        $res['supports_ed448'] = $algo->supportsKeyAlgorithm(Ed448AlgorithmIdentifier::create());
    }
    return $res;
}

function opSpkiDecode(array $case): array
{
    $spki = isset($case['pem'])
        ? PublicKeyInfo::fromPEM(PEM::fromString((string) $case['pem']))
        : PublicKeyInfo::fromDER(hexToBinStrict((string) $case['der_hex']));
    $pk = $spki->publicKey();
    $res = [
        'oid' => $spki->algorithmIdentifier()->oid(),
        'key_id_hex' => bin2hex($spki->keyIdentifier()),
        'key_id64_hex' => bin2hex($spki->keyIdentifier64()),
        'public_key_class' => (new ReflectionClass($pk))->getShortName(),
        'der_hex' => bin2hex($spki->toDER()),
    ];
    if ($pk instanceof RSAPublicKey) {
        $res['modulus'] = $pk->modulus();
        $res['public_exponent'] = $pk->publicExponent();
    } elseif ($pk instanceof ECPublicKey) {
        $res['named_curve'] = $pk->hasNamedCurve() ? $pk->namedCurve() : null;
        $res['compressed'] = $pk->isCompressed();
        $res['ec_point_hex'] = bin2hex($pk->ECPoint());
    }
    return $res;
}

function opPkcs8Decode(array $case): array
{
    $oak = isset($case['pem'])
        ? OneAsymmetricKey::fromPEM(PEM::fromString((string) $case['pem']))
        : OneAsymmetricKey::fromDER(hexToBinStrict((string) $case['der_hex']));
    $pk = $oak->privateKey();
    $res = [
        'version' => $oak->version(),
        'oid' => $oak->algorithmIdentifier()->oid(),
        'private_key_class' => (new ReflectionClass($pk))->getShortName(),
        'has_public_key_data' => $oak->hasPublicKeyData(),
        'der_hex' => bin2hex($oak->toDER()),
    ];
    if ($pk instanceof RSAPrivateKey) {
        $res['modulus_len'] = strlen($pk->modulus());
        $res['public_exponent'] = $pk->publicExponent();
    } elseif ($pk instanceof ECPrivateKey) {
        $res['named_curve'] = $pk->hasNamedCurve() ? $pk->namedCurve() : null;
        $res['has_public_key'] = $pk->hasPublicKey();
    }
    try {
        $res['public_key_id_hex'] = bin2hex($oak->publicKeyInfo()->keyIdentifier());
    } catch (LogicException) {
        $res['public_key_id_hex'] = null;
    }
    return $res;
}

function opSignatureDecode(array $case): array
{
    $algo = sigAlgoFromOid((string) $case['algo_oid']);
    $sig = Signature::fromSignatureData(hexToBinStrict((string) $case['sig_hex']), $algo);
    $res = [
        'class' => (new ReflectionClass($sig))->getShortName(),
        'bit_string_hex' => bin2hex($sig->bitString()->string()),
    ];
    if ($sig instanceof ECSignature) {
        $res['r'] = $sig->r();
        $res['s'] = $sig->s();
    }
    return $res;
}

function opCryptoSign(array $case): array
{
    $crypto = Crypto::getDefault();
    $priv = PrivateKeyInfo::fromPEM(PEM::fromString((string) $case['private_key_pem']));
    $pub = PublicKeyInfo::fromPEM(PEM::fromString((string) $case['public_key_pem']));
    $algo = sigAlgoFromOid((string) $case['algo_oid']);
    $data = hexToBinStrict((string) $case['data_hex']);
    $sig = $crypto->sign($data, $priv, $algo);
    $verified = $crypto->verify($data, $sig, $pub, $algo);
    return [
        'sig_hex' => bin2hex($sig->bitString()->string()),
        'verified' => $verified,
    ];
}

function opCryptoVerify(array $case): array
{
    $crypto = Crypto::getDefault();
    $pub = PublicKeyInfo::fromPEM(PEM::fromString((string) $case['public_key_pem']));
    $algo = sigAlgoFromOid((string) $case['algo_oid']);
    $data = hexToBinStrict((string) $case['data_hex']);
    $sig = Signature::fromSignatureData(hexToBinStrict((string) $case['sig_hex']), $algo);
    return [
        'verified' => $crypto->verify($data, $sig, $pub, $algo),
    ];
}

function opCryptoCipher(array $case): array
{
    $crypto = Crypto::getDefault();
    $algo = AlgorithmIdentifier::fromASN1(Sequence::fromDER(hexToBinStrict((string) $case['algo_der_hex'])));
    if (! $algo instanceof CipherAlgorithmIdentifier) {
        throw new InvalidArgumentException('Not a cipher algorithm');
    }
    $key = hexToBinStrict((string) $case['key_hex']);
    $pt = hexToBinStrict((string) $case['plaintext_hex']);
    $ct = $crypto->encrypt($pt, $key, $algo);
    $dec = $crypto->decrypt($ct, $key, $algo);
    return [
        'ciphertext_hex' => bin2hex($ct),
        'decrypted_hex' => bin2hex($dec),
    ];
}

function opDnParse(array $case): array
{
    $name = isset($case['der_hex'])
        ? Name::fromASN1(Sequence::fromDER(hexToBinStrict((string) $case['der_hex'])))
        : Name::fromString((string) $case['dn']);
    $rdns = [];
    foreach ($name->all() as $rdn) {
        $atvs = [];
        foreach ($rdn->all() as $atv) {
            $atvs[] = [
                'oid' => $atv->type()->oid(),
                'name' => $atv->type()->typeName(),
                'value' => $atv->value()->stringValue(),
                'rfc2253' => $atv->value()->rfc2253String(),
            ];
        }
        $rdns[] = $atvs;
    }
    return [
        'string' => $name->toString(),
        'der_hex' => bin2hex($name->toASN1()->toDER()),
        'rdns' => $rdns,
    ];
}

function opDnEscape(array $case): array
{
    return ['escaped' => DNParser::escapeString((string) $case['raw'])];
}

function opNameEquals(array $case): array
{
    $a = isset($case['der_a_hex'])
        ? Name::fromASN1(Sequence::fromDER(hexToBinStrict((string) $case['der_a_hex'])))
        : Name::fromString((string) $case['dn_a']);
    $b = isset($case['der_b_hex'])
        ? Name::fromASN1(Sequence::fromDER(hexToBinStrict((string) $case['der_b_hex'])))
        : Name::fromString((string) $case['dn_b']);
    return ['equals' => $a->equals($b)];
}

function opStringPrep(array $case): array
{
    $preparer = StringPreparer::forStringType((int) $case['string_type'])
        ->withCaseFolding((bool) $case['case_fold']);
    $out = $preparer->prepare(hexToBinStrict((string) $case['input_hex']));
    return [
        'prepared_hex' => bin2hex($out),
        'prepared_utf8' => $out,
    ];
}

function opGeneralNameDecode(array $case): array
{
    $gn = GeneralName::fromASN1(Element::fromDER(hexToBinStrict((string) $case['der_hex']))->expectTagged());
    return [
        'tag' => $gn->tag(),
        'class' => (new ReflectionClass($gn))->getShortName(),
        'string' => $gn->string(),
        'der_hex' => bin2hex($gn->toASN1()->toDER()),
    ];
}

function serializeExtension(Extension $ext): array
{
    $res = [
        'oid' => $ext->oid(),
        'name' => $ext->extensionName(),
        'critical' => $ext->isCritical(),
        'class' => (new ReflectionClass($ext))->getShortName(),
    ];
    if ($ext instanceof BasicConstraintsExtension) {
        $res['ca'] = $ext->isCA();
        $res['path_len'] = $ext->hasPathLen() ? $ext->pathLen() : null;
    } elseif ($ext instanceof KeyUsageExtension) {
        $res['flags'] = [
            'digital_signature' => $ext->isDigitalSignature(),
            'non_repudiation' => $ext->isNonRepudiation(),
            'key_encipherment' => $ext->isKeyEncipherment(),
            'data_encipherment' => $ext->isDataEncipherment(),
            'key_agreement' => $ext->isKeyAgreement(),
            'key_cert_sign' => $ext->isKeyCertSign(),
            'crl_sign' => $ext->isCRLSign(),
            'encipher_only' => $ext->isEncipherOnly(),
            'decipher_only' => $ext->isDecipherOnly(),
        ];
    } elseif ($ext instanceof ExtendedKeyUsageExtension) {
        $res['purposes'] = $ext->purposes();
    } elseif ($ext instanceof SubjectKeyIdentifierExtension) {
        $res['key_id_hex'] = bin2hex($ext->keyIdentifier());
    } elseif ($ext instanceof AuthorityKeyIdentifierExtension) {
        $res['key_id_hex'] = $ext->hasKeyIdentifier() ? bin2hex($ext->keyIdentifier()) : null;
        $res['issuer'] = $ext->hasIssuer() ? array_map(static fn (GeneralName $g): string => $g->string(), $ext->issuer()->all()) : null;
        $res['serial'] = $ext->hasSerial() ? $ext->serial() : null;
    } elseif ($ext instanceof SubjectAlternativeNameExtension || $ext instanceof IssuerAlternativeNameExtension) {
        $res['names'] = array_map(static fn (GeneralName $g): array => ['tag' => $g->tag(), 'string' => $g->string()], $ext->names()->all());
    } elseif ($ext instanceof CertificatePoliciesExtension) {
        $policies = [];
        foreach ($ext as $pi) {
            $quals = [];
            foreach ($pi->qualifiers() as $q) {
                if ($q instanceof CPSQualifier) {
                    $quals[] = ['oid' => $q->oid(), 'uri' => $q->uri()];
                } elseif ($q instanceof UserNoticeQualifier) {
                    $quals[] = [
                        'oid' => $q->oid(),
                        'explicit_text' => $q->hasExplicitText() ? $q->explicitText()->string() : null,
                        'org' => $q->hasNoticeRef() ? $q->noticeRef()->organization()->string() : null,
                        'numbers' => $q->hasNoticeRef() ? $q->noticeRef()->numbers() : null,
                    ];
                }
            }
            $policies[] = ['oid' => $pi->oid(), 'qualifiers' => $quals];
        }
        $res['policies'] = $policies;
    } elseif ($ext instanceof PolicyMappingsExtension) {
        $res['mappings'] = array_map(
            static fn ($m): array => ['issuer' => $m->issuerDomainPolicy(), 'subject' => $m->subjectDomainPolicy()],
            $ext->mappings()
        );
    } elseif ($ext instanceof PolicyConstraintsExtension) {
        $res['require_explicit_policy'] = $ext->hasRequireExplicitPolicy() ? $ext->requireExplicitPolicy() : null;
        $res['inhibit_policy_mapping'] = $ext->hasInhibitPolicyMapping() ? $ext->inhibitPolicyMapping() : null;
    } elseif ($ext instanceof InhibitAnyPolicyExtension) {
        $res['skip_certs'] = $ext->skipCerts();
    } elseif ($ext instanceof NameConstraintsExtension) {
        $mapSub = static fn ($s): array => [
            'tag' => $s->base()->tag(),
            'base' => $s->base()->string(),
            'min' => $s->getMin(),
            'max' => $s->getMax(),
        ];
        $res['permitted'] = $ext->hasPermittedSubtrees() ? array_map($mapSub, $ext->permittedSubtrees()->all()) : null;
        $res['excluded'] = $ext->hasExcludedSubtrees() ? array_map($mapSub, $ext->excludedSubtrees()->all()) : null;
    } elseif ($ext instanceof CRLDistributionPointsExtension) {
        $dps = [];
        foreach ($ext->distributionPoints() as $dp) {
            $dpName = null;
            if ($dp->hasDistributionPointName()) {
                $n = $dp->distributionPointName();
                if ($n instanceof FullName) {
                    $dpName = ['type' => 'full_name', 'names' => array_map(static fn (GeneralName $g): string => $g->string(), $n->names()->all())];
                } elseif ($n instanceof RelativeName) {
                    $dpName = ['type' => 'relative_name', 'rdn' => $n->rdn()->toString()];
                }
            }
            $dps[] = [
                'name' => $dpName,
                'reasons_hex' => $dp->hasReasons() ? bin2hex($dp->reasons()->toASN1()->toDER()) : null,
                'crl_issuer' => $dp->hasCRLIssuer() ? array_map(static fn (GeneralName $g): string => $g->string(), $dp->crlIssuer()->all()) : null,
            ];
        }
        $res['distribution_points'] = $dps;
    } elseif ($ext instanceof AuthorityInformationAccessExtension || $ext instanceof SubjectInformationAccessExtension) {
        $res['access'] = array_map(
            static fn ($a): array => ['method' => $a->accessMethod(), 'location' => $a->accessLocation()->string()],
            $ext->accessDescriptions()
        );
    } elseif ($ext instanceof SubjectDirectoryAttributesExtension) {
        $res['attr_oids'] = array_map(static fn ($a): string => $a->oid(), $ext->all());
    } elseif ($ext instanceof AAControlsExtension) {
        $res['path_len'] = $ext->hasPathLen() ? $ext->pathLen() : null;
        $res['permitted_attrs'] = $ext->hasPermittedAttrs() ? $ext->permittedAttrs() : null;
        $res['excluded_attrs'] = $ext->hasExcludedAttrs() ? $ext->excludedAttrs() : null;
        $res['permit_unspecified'] = $ext->permitUnSpecified();
    } elseif ($ext instanceof NoRevocationAvailableExtension) {
        $res['no_rev_avail'] = true;
    } elseif ($ext instanceof TargetInformationExtension) {
        $targets = [];
        foreach ($ext->targets()->all() as $t) {
            $kind = $t instanceof TargetName ? 'name' : ($t instanceof TargetGroup ? 'group' : 'other');
            $targets[] = ['kind' => $kind, 'value' => $t->string()];
        }
        $res['targets'] = $targets;
    } elseif ($ext instanceof UnknownExtension) {
        $res['raw_hex'] = bin2hex($ext->extensionValue());
    }
    return $res;
}

function opExtensionDecode(array $case): array
{
    $ext = Extension::fromASN1(Sequence::fromDER(hexToBinStrict((string) $case['der_hex'])));
    return [
        'extension' => serializeExtension($ext),
        'der_hex' => bin2hex($ext->toASN1()->toDER()),
    ];
}

function opCertDecode(array $case): array
{
    $cert = isset($case['pem'])
        ? Certificate::fromPEM(PEM::fromString((string) $case['pem']))
        : Certificate::fromDER(hexToBinStrict((string) $case['der_hex']));
    $tbs = $cert->tbsCertificate();
    $exts = [];
    foreach ($tbs->extensions() as $ext) {
        $exts[] = serializeExtension($ext);
    }
    $res = [
        'version' => $tbs->version(),
        'serial' => $tbs->serialNumber(),
        'signature_algo_oid' => $cert->signatureAlgorithm()->oid(),
        'issuer' => $tbs->issuer()->toString(),
        'subject' => $tbs->subject()->toString(),
        'not_before' => $tbs->validity()->notBefore()->dateTime()->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z'),
        'not_after' => $tbs->validity()->notAfter()->dateTime()->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z'),
        'spki_key_id_hex' => bin2hex($tbs->subjectPublicKeyInfo()->keyIdentifier()),
        'is_self_issued' => $cert->isSelfIssued(),
        'extensions' => $exts,
        'der_hex' => bin2hex($cert->toDER()),
    ];
    if (isset($case['verify_with_pem'])) {
        $pub = PublicKeyInfo::fromPEM(PEM::fromString((string) $case['verify_with_pem']));
        $res['verified'] = $cert->verify($pub);
    }
    return $res;
}

function opCertSign(array $case): array
{
    $subject = Name::fromString((string) $case['subject']);
    $issuer = Name::fromString((string) $case['issuer']);
    $pub = PublicKeyInfo::fromPEM(PEM::fromString((string) $case['subject_public_key_pem']));
    $priv = PrivateKeyInfo::fromPEM(PEM::fromString((string) $case['issuer_private_key_pem']));
    $issuerPub = PublicKeyInfo::fromPEM(PEM::fromString((string) $case['issuer_public_key_pem']));
    $validity = Validity::fromStrings((string) $case['not_before'], (string) $case['not_after'], 'UTC');
    $tbs = TBSCertificate::create($subject, $pub, $issuer, $validity)
        ->withSerialNumber((string) $case['serial']);
    if (!empty($case['extensions_der_hex'])) {
        $exts = [];
        foreach ($case['extensions_der_hex'] as $hex) {
            $exts[] = Extension::fromASN1(Sequence::fromDER(hexToBinStrict((string) $hex)));
        }
        $tbs = $tbs->withExtensions(Extensions::create(...$exts));
    }
    $algo = sigAlgoFromOid((string) $case['algo_oid']);
    $cert = $tbs->sign($algo, $priv);
    return [
        'der_hex' => bin2hex($cert->toDER()),
        'pem' => $cert->toPEM()->string(),
        'verified' => $cert->verify($issuerPub),
    ];
}

function opCertBundle(array $case): array
{
    $certs = array_map(static fn (string $p): Certificate => Certificate::fromPEM(PEM::fromString($p)), $case['certs_pem']);
    $bundle = CertificateBundle::create(...$certs);
    $target = Certificate::fromPEM(PEM::fromString((string) $case['target_pem']));
    $skiMatches = $bundle->allBySubjectKeyIdentifier(hexToBinStrict((string) $case['lookup_ski_hex']));
    return [
        'count' => count($bundle),
        'contains_target' => $bundle->contains($target),
        'ski_match_serials' => array_map(static fn (Certificate $c): string => $c->tbsCertificate()->serialNumber(), $skiMatches),
    ];
}

function opCsrDecodeVerify(array $case): array
{
    $csr = isset($case['pem'])
        ? CertificationRequest::fromPEM(PEM::fromString((string) $case['pem']))
        : CertificationRequest::fromDER(hexToBinStrict((string) $case['der_hex']));
    $info = $csr->certificationRequestInfo();
    $exts = [];
    if ($info->hasAttributes() && $info->attributes()->hasExtensionRequest()) {
        foreach ($info->attributes()->extensionRequest()->extensions() as $ext) {
            $exts[] = serializeExtension($ext);
        }
    }
    return [
        'version' => $info->version(),
        'subject' => $info->subject()->toString(),
        'signature_algo_oid' => $csr->signatureAlgorithm()->oid(),
        'spki_key_id_hex' => bin2hex($info->subjectPKInfo()->keyIdentifier()),
        'extensions' => $exts,
        'verified' => $csr->verify(),
        'der_hex' => bin2hex($csr->toDER()),
    ];
}

function opCsrSign(array $case): array
{
    $subject = Name::fromString((string) $case['subject']);
    $priv = PrivateKeyInfo::fromPEM(PEM::fromString((string) $case['private_key_pem']));
    $pub = PublicKeyInfo::fromPEM(PEM::fromString((string) $case['public_key_pem']));
    $info = CertificationRequestInfo::create($subject, $pub);
    if (!empty($case['extensions_der_hex'])) {
        $exts = array_map(
            static fn (string $hex): Extension => Extension::fromASN1(Sequence::fromDER(hexToBinStrict($hex))),
            $case['extensions_der_hex']
        );
        $info = $info->withExtensionRequest(Extensions::create(...$exts));
    }
    $csr = $info->sign(sigAlgoFromOid((string) $case['algo_oid']), $priv);
    return [
        'der_hex' => bin2hex($csr->toDER()),
        'pem' => $csr->toPEM()->string(),
        'verified' => $csr->verify(),
    ];
}

function opTbsFromCsr(array $case): array
{
    $csr = CertificationRequest::fromPEM(PEM::fromString((string) $case['csr_pem']));
    $allowed = $case['allowed_extension_oids'] ?? null;
    $tbs = TBSCertificate::fromCSR($csr, $allowed);
    $oids = [];
    foreach ($tbs->extensions() as $ext) {
        $oids[] = $ext->oid();
    }
    return [
        'subject' => $tbs->subject()->toString(),
        'extension_oids' => $oids,
    ];
}

function opAcDecodeVerify(array $case): array
{
    $ac = isset($case['pem'])
        ? AttributeCertificate::fromPEM(PEM::fromString((string) $case['pem']))
        : AttributeCertificate::fromDER(hexToBinStrict((string) $case['der_hex']));
    $info = $ac->acinfo();
    $attrs = [];
    foreach ($info->attributes()->all() as $attr) {
        $attrs[] = [
            'oid' => $attr->oid(),
            'values' => array_map(static fn ($v): string => $v->stringValue(), $attr->values()),
        ];
    }
    $exts = [];
    foreach ($info->extensions() as $ext) {
        $exts[] = serializeExtension($ext);
    }
    $res = [
        'version' => $info->version(),
        'serial' => $info->serialNumber(),
        'signature_algo_oid' => $ac->signatureAlgorithm()->oid(),
        'issuer' => $info->issuer()->name()->toString(),
        'not_before' => $info->validityPeriod()->notBeforeTime()->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z'),
        'not_after' => $info->validityPeriod()->notAfterTime()->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z'),
        'attributes' => $attrs,
        'extensions' => $exts,
        'der_hex' => bin2hex($ac->toDER()),
    ];
    if (isset($case['issuer_cert_pem'])) {
        $ic = Certificate::fromPEM(PEM::fromString((string) $case['issuer_cert_pem']));
        $res['is_issued_by'] = $ac->isIssuedBy($ic);
        $res['verified'] = $ac->verify($ic->tbsCertificate()->subjectPublicKeyInfo());
    }
    if (isset($case['holder_cert_pem'])) {
        $hc = Certificate::fromPEM(PEM::fromString((string) $case['holder_cert_pem']));
        $res['is_held_by'] = $ac->isHeldBy($hc);
    }
    return $res;
}

function opAcValidate(array $case): array
{
    $ac = AttributeCertificate::fromPEM(PEM::fromString((string) $case['ac_pem']));
    $holderCerts = array_map(static fn (string $p): Certificate => Certificate::fromPEM(PEM::fromString($p)), $case['holder_path_pems']);
    $issuerCerts = array_map(static fn (string $p): Certificate => Certificate::fromPEM(PEM::fromString($p)), $case['issuer_path_pems']);
    $anchor = Certificate::fromPEM(PEM::fromString((string) $case['trust_anchor_pem']));
    $holderPath = CertificationPath::create(...$holderCerts);
    $issuerPath = CertificationPath::create(...$issuerCerts);

    $pvc = PathValidationConfig::defaultConfig()
        ->withDateTime(new DateTimeImmutable((string) $case['eval_time'], new DateTimeZone('UTC')))
        ->withTrustAnchor($anchor);
    $cfg = ACValidationConfig::create($holderPath, $issuerPath)
        ->withEvaluationTime(new DateTimeImmutable((string) $case['eval_time'], new DateTimeZone('UTC')))
        ->withPathValidationConfig($pvc);

    if (!empty($case['targets'])) {
        $targets = [];
        foreach ($case['targets'] as $t) {
            $gn = match ($t['gn_type']) {
                'dns' => DNSName::create((string) $t['value']),
                'uri' => UniformResourceIdentifier::create((string) $t['value']),
                default => throw new InvalidArgumentException("Unknown target gn_type"),
            };
            $targets[] = match ($t['kind']) {
                'name' => TargetName::create($gn),
                'group' => TargetGroup::create($gn),
                default => throw new InvalidArgumentException("Unknown target kind"),
            };
        }
        $cfg = $cfg->withTargets(...$targets);
    }
    if (!empty($case['trusted_aa_pems'])) {
        $aas = array_map(static fn (string $p): Certificate => Certificate::fromPEM(PEM::fromString($p)), $case['trusted_aa_pems']);
        $cfg = $cfg->withTrustedAttributeAuthorities(...$aas);
    }
    if (!empty($case['additional_critical_oids'])) {
        $cfg = $cfg->withAdditionalCriticalExtensions(...$case['additional_critical_oids']);
    }

    $validator = ACValidator::create($ac, $cfg);
    $validated = $validator->validate();
    return ['serial' => $validated->acinfo()->serialNumber()];
}

function opPathBuild(array $case): array
{
    $target = Certificate::fromPEM(PEM::fromString((string) $case['target_pem']));
    $anchors = CertificateBundle::create(...array_map(
        static fn (string $p): Certificate => Certificate::fromPEM(PEM::fromString($p)),
        $case['trust_anchors_pems']
    ));
    $inters = !empty($case['intermediates_pems'])
        ? CertificateBundle::create(...array_map(
            static fn (string $p): Certificate => Certificate::fromPEM(PEM::fromString($p)),
            $case['intermediates_pems']
        ))
        : null;
    $builder = CertificationPathBuilder::create($anchors);
    $all = $builder->allPathsToTarget($target, $inters);
    $shortest = $builder->shortestPathToTarget($target, $inters);
    return [
        'path_count' => count($all),
        'shortest_path_serials' => array_map(
            static fn (Certificate $c): string => $c->tbsCertificate()->serialNumber(),
            $shortest->certificates()
        ),
    ];
}

function opPathValidate(array $case): array
{
    if (isset($case['chain_pems'])) {
        $certs = array_map(static fn (string $p): Certificate => Certificate::fromPEM(PEM::fromString($p)), $case['chain_pems']);
        $path = CertificationPath::fromCertificateChain(CertificateChain::create(...$certs));
    } else {
        $certs = array_map(static fn (string $p): Certificate => Certificate::fromPEM(PEM::fromString($p)), $case['path_pems']);
        $path = CertificationPath::create(...$certs);
    }
    $cfg = PathValidationConfig::defaultConfig()
        ->withDateTime(new DateTimeImmutable((string) $case['date_time'], new DateTimeZone('UTC')));
    if (isset($case['enforce_anchor'])) {
        $cfg = $cfg->withTrustAnchorConstraintsEnforced($case['enforce_anchor'])
            ->withSubjectEmailAddressesConstrained($case['subject_email'])
            ->withCommonNameHostsConstrained($case['common_name']);
    }
    if (isset($case['trust_anchor_pem'])) {
        $cfg = $cfg->withTrustAnchor(Certificate::fromPEM(PEM::fromString((string) $case['trust_anchor_pem'])));
    }
    if (isset($case['max_length'])) {
        $cfg = $cfg->withMaxLength((int) $case['max_length']);
    }
    if (isset($case['policy_set'])) {
        $cfg = $cfg->withPolicySet(...$case['policy_set']);
    }
    if (!empty($case['hardened'])) {
        $cfg = $cfg
            ->withAllowedSignatureAlgorithms(...PathValidationConfig::HARDENED_ALLOWED_SIGNATURE_ALGORITHMS)
            ->withMinimumRSAKeySize(PathValidationConfig::HARDENED_MINIMUM_RSA_KEY_SIZE)
            ->withMinimumECKeySize(PathValidationConfig::HARDENED_MINIMUM_EC_KEY_SIZE);
    }
    if (isset($case['allowed_sig_oids'])) {
        $cfg = $cfg->withAllowedSignatureAlgorithms(...$case['allowed_sig_oids']);
    }
    if (isset($case['min_rsa_bits'])) {
        $cfg = $cfg->withMinimumRSAKeySize((int) $case['min_rsa_bits']);
    }
    if (isset($case['min_ec_bits'])) {
        $cfg = $cfg->withMinimumECKeySize((int) $case['min_ec_bits']);
    }
    if (isset($case['explicit_policy'])) {
        $cfg = $cfg->withExplicitPolicy((bool) $case['explicit_policy']);
    }
    if (isset($case['policy_mapping_inhibit'])) {
        $cfg = $cfg->withPolicyMappingInhibit((bool) $case['policy_mapping_inhibit']);
    }
    if (isset($case['any_policy_inhibit'])) {
        $cfg = $cfg->withAnyPolicyInhibit((bool) $case['any_policy_inhibit']);
    }
    if (isset($case['legacy_v1_intermediates'])) {
        $cfg = $cfg->withLegacyV1IntermediatesTrusted((bool) $case['legacy_v1_intermediates']);
    }
    if (!empty($case['additional_critical_oids'])) {
        $cfg = $cfg->withAdditionalCriticalExtensions(...$case['additional_critical_oids']);
    }
    $result = $path->validate($cfg);
    return [
        'anchor_policies' => array_map(static fn ($p): string => $p->oid(), $result->userConstrainedPolicies()),
        'leaf_serial' => $result->certificate()->tbsCertificate()->serialNumber(),
        'policies' => array_map(static fn ($p): string => $p->oid(), $result->policies()),
    ];
}

function opPssVerify(array $case): array
{
    $certificate = Certificate::fromDER(base64_decode($case['cert_der'], true));
    return ['verified' => $certificate->verify($certificate->tbsCertificate()->subjectPublicKeyInfo())];
}
