import bdkpython as bdk
import pytest

from bitcoin_safe_lib.bitcoin_data.data import Data, DataType
from bitcoin_safe_lib.bitcoin_data.utils import InconsistentDescriptors
from bitcoin_qr_tools.unified_decoder import UnifiedDecoder
from bitcoin_qr_tools.unified_encoder import QrExportTypes, UnifiedEncoder


def test_descriptor():
    # descriptor export from sparrow
    # the strange thing is that sparrow shows
    # "wpkh([7d315cd9/84h/1h/0h]tpubDCUCSorYswSAurXv7ZcwfkPR8ms2fmxkEW7LFHuLs85wsCngaNAEVFkAvZSabsnz2VH6NvH4uFd4tZ8J3PSaVaxchE8QCd9wxak5Sugnd9p/<0;1>/*)#3gahv2xk"
    # but the qr code contains "wpkh([7d315cd9/84'/1'/0']tpubDCUCSorYswSAurXv7ZcwfkPR8ms2fmxkEW7LFHuLs85wsCngaNAEVFkAvZSabsnz2VH6NvH4uFd4tZ8J3PSaVaxchE8QCd9wxak5Sugnd9p)#ca2wu8zu"
    s = "UR:CRYPTO-OUTPUT/TAADMWTAADDLOLAOWKAXHDCLAOVDGSDWLDGMAOIEIDECDPKSPABKRSLUSPWPVAPSFZIEPSMUJLBYETIEFZCFVYDYRTAAHDCXGLBKNBPSPETIJNLYATMUSPNTZCHEFXYTFRFGEHVWDIMEOSINLPHTUTKTWPMERPHGAHTAADEHOEADAEAOADAMTAADDYOTADLNCSGHYKADYKAEYKAOCYKIEHHHTAAXAXAYCYFNLRPAGLLGGSMTFR"
    meta_data_handler = UnifiedDecoder(bdk.Network.REGTEST)
    meta_data_handler.add(s)
    assert meta_data_handler.is_complete()
    data = meta_data_handler.get_complete_data()
    assert data.data_type == DataType.Descriptor
    assert (
        data.data_as_string()
        == "wpkh([7d315cd9/84'/1'/0']tpubDCUCSorYswSAurXv7ZcwfkPR8ms2fmxkEW7LFHuLs85wsCngaNAEVFkAvZSabsnz2VH6NvH4uFd4tZ8J3PSaVaxchE8QCd9wxak5Sugnd9p)#ca2wu8zu"
    )


def test_multipath_descriptor1():
    # 2 descriptors in 2 lines  (coldcard style)
    parts = [
        """wsh(sortedmulti(2,[45f35351/48h/1h/0h/2h]tpubDEY3tNWvDs8J6xAmwoirxgff61gPN1V6U5numeb6xjvZRB883NPPpRYHt2A6fUE3YyzDLezFfuosBdXsdXJhJUcpqYWF9EEBmWqG3rG8sdy/<0;1>/*,[829074ff/48h/1h/0h/2h]tpubDDx9arPwEvHGnnkKN1YJXFE4W6JZXyVX9HGjZW75nWe1FCsTYu2k3i7VtCwhGR9zj6UUYnseZUnwL7T6Znru3NmXkcjEQxMqRx7Rxz8rPp4/<0;1>/*,[d5b43540/48h/1h/0h/2h]tpubDFnCcKU3iUF4sPeQC68r2ewDaBB7TvLmQBTs12hnNS8nu6CPjZPmzapp7Woz6bkFuLfSjSpg6gacheKBaWBhDnEbEpKtCnVFdQnfhYGkPQF/<0;1>/*))#54uq36v8"""
    ]
    meta_data_handler = UnifiedDecoder(bdk.Network.REGTEST)
    for part in parts:
        meta_data_handler.add(part)
    assert meta_data_handler.is_complete()
    data = meta_data_handler.get_complete_data()
    assert data.data_type == DataType.Descriptor, "Wrong type"
    # bdk returns '  instead of h  (which sparrrow does), so the checksum is different
    assert (
        data.data_as_string()
        == "wsh(sortedmulti(2,[45f35351/48'/1'/0'/2']tpubDEY3tNWvDs8J6xAmwoirxgff61gPN1V6U5numeb6xjvZRB883NPPpRYHt2A6fUE3YyzDLezFfuosBdXsdXJhJUcpqYWF9EEBmWqG3rG8sdy/<0;1>/*,[829074ff/48'/1'/0'/2']tpubDDx9arPwEvHGnnkKN1YJXFE4W6JZXyVX9HGjZW75nWe1FCsTYu2k3i7VtCwhGR9zj6UUYnseZUnwL7T6Znru3NmXkcjEQxMqRx7Rxz8rPp4/<0;1>/*,[d5b43540/48'/1'/0'/2']tpubDFnCcKU3iUF4sPeQC68r2ewDaBB7TvLmQBTs12hnNS8nu6CPjZPmzapp7Woz6bkFuLfSjSpg6gacheKBaWBhDnEbEpKtCnVFdQnfhYGkPQF/<0;1>/*))#62l47g2m"
    )

    # mainnet

    # 2 descriptors in 2 lines  (coldcard style)
    parts = [
        """wsh(sortedmulti(2,[b4b8e8de/48h/0h/0h/2h]xpub6DfgZZfpDv5JRrigvK9ce264NmRofrevrcmx1N5Y2yA9yPBQ7iSu2bmxVcW6yXT4g7GhaTe97nWTQifHLzksEWDC7va8dV5ygSGRqzDsUyW/<0;1>/*,[829074ff/48h/0h/0h/2h]xpub6F7kX4BXQmadkhCEFfyfAP9xKH4KPPVvetJWuvTDa5DQQdbsMHhiV9sEnXFvA6iBrXPTHekngbRPwBniUHxCBnbt6HutPKgMwcytd4pjunM/<0;1>/*,[c40fbbb2/48h/0h/0h/2h]xpub6ESDx8itWPF2Evgg5WTrBJwXoz3KFAbrdFemct7452QMyXa9G2NKsyNPmi2HPCzAPDop44wGPYVGHBBAZ92o24H6aENRTgzhB9g7mVYfHWr/<0;1>/*))#5rd0djqx"""
    ]
    meta_data_handler = UnifiedDecoder(bdk.Network.BITCOIN)
    for part in parts:
        meta_data_handler.add(part)
    assert meta_data_handler.is_complete()
    data = meta_data_handler.get_complete_data()
    assert data.data_type == DataType.Descriptor, "Wrong type"
    # bdk returns '  instead of h  (which sparrrow does), so the checksum is different
    assert (
        data.data_as_string()
        == "wsh(sortedmulti(2,[b4b8e8de/48'/0'/0'/2']xpub6DfgZZfpDv5JRrigvK9ce264NmRofrevrcmx1N5Y2yA9yPBQ7iSu2bmxVcW6yXT4g7GhaTe97nWTQifHLzksEWDC7va8dV5ygSGRqzDsUyW/<0;1>/*,[829074ff/48'/0'/0'/2']xpub6F7kX4BXQmadkhCEFfyfAP9xKH4KPPVvetJWuvTDa5DQQdbsMHhiV9sEnXFvA6iBrXPTHekngbRPwBniUHxCBnbt6HutPKgMwcytd4pjunM/<0;1>/*,[c40fbbb2/48'/0'/0'/2']xpub6ESDx8itWPF2Evgg5WTrBJwXoz3KFAbrdFemct7452QMyXa9G2NKsyNPmi2HPCzAPDop44wGPYVGHBBAZ92o24H6aENRTgzhB9g7mVYfHWr/<0;1>/*))#6uw6zqx6"
    )


def test_multipath_descriptor():
    # 2 descriptors in 2 lines  (coldcard style)
    parts = [
        """wpkh([0f056943/84h/1h/0h]tpubDC7jGaaSE66Pn4dgtbAAstde4bCyhSUs4r3P8WhMVvPByvcRrzrwqSvpF9Ghx83Z1LfVugGRrSBko5UEKELCz9HoMv5qKmGq3fqnnbS5E9r/0/*)#erexmnep
    wpkh([0f056943/84h/1h/0h]tpubDC7jGaaSE66Pn4dgtbAAstde4bCyhSUs4r3P8WhMVvPByvcRrzrwqSvpF9Ghx83Z1LfVugGRrSBko5UEKELCz9HoMv5qKmGq3fqnnbS5E9r/1/*)#ghu8xxfe"""
    ]
    meta_data_handler = UnifiedDecoder(bdk.Network.REGTEST)
    for part in parts:
        meta_data_handler.add(part)
    assert meta_data_handler.is_complete()
    data = meta_data_handler.get_complete_data()
    assert data.data_type == DataType.Descriptor, "Wrong type"
    # bdk returns '  instead of h  (which sparrrow does), so the checksum is different
    assert (
        data.data_as_string()
        == "wpkh([0f056943/84'/1'/0']tpubDC7jGaaSE66Pn4dgtbAAstde4bCyhSUs4r3P8WhMVvPByvcRrzrwqSvpF9Ghx83Z1LfVugGRrSBko5UEKELCz9HoMv5qKmGq3fqnnbS5E9r/<0;1>/*)#86p2gdxy"
    )

    # 2 different descriptors (2. invalid) in 2 lines  (coldcard style)    should trough error
    parts = [
        """wpkh([0f056943/84h/1h/0h]tpubDC7jGaaSE66Pn4dgtbAAstde4bCyhSUs4r3P8WhMVvPByvcRrzrwqSvpF9Ghx83Z1LfVugGRrSBko5UEKELCz9HoMv5qKmGq3fqnnbS5E9r/0/*)
    wpkh([0f05a943/84h/1h/0h]tpubaaaaGaaSE66Pn4dgtbAAstde4bCyhSUs4r3P8WhMVvPByvcRrzrwqSvpF9Ghx83Z1LfVugGRrSBko5UEKELCz9HoMv5qKmGq3fqnnbS5E9r/1/*)"""
    ]
    meta_data_handler = UnifiedDecoder(bdk.Network.REGTEST)
    exceptionwas_raised = False

    for part in parts:
        meta_data_handler.add(part)
    assert meta_data_handler.is_complete()
    with pytest.raises(InconsistentDescriptors) as exc_info:
        meta_data_handler.get_complete_data()

    # 2 different descriptors (both valid) in 2 lines  (coldcard style)    should trough error
    parts = [
        """wpkh([0f056943/84h/1h/0h]tpubDC7jGaaSE66Pn4dgtbAAstde4bCyhSUs4r3P8WhMVvPByvcRrzrwqSvpF9Ghx83Z1LfVugGRrSBko5UEKELCz9HoMv5qKmGq3fqnnbS5E9r/0/*)
    wpkh([7d315cd9/84h/1h/0h]tpubDCUCSorYswSAurXv7ZcwfkPR8ms2fmxkEW7LFHuLs85wsCngaNAEVFkAvZSabsnz2VH6NvH4uFd4tZ8J3PSaVaxchE8QCd9wxak5Sugnd9p/1/*)"""
    ]
    meta_data_handler = UnifiedDecoder(bdk.Network.REGTEST)
    exceptionwas_raised = False
    try:
        for part in parts:
            meta_data_handler.add(part)
        assert meta_data_handler.is_complete()
        meta_data_handler.get_complete_data()
    except InconsistentDescriptors:
        exceptionwas_raised = True
    assert exceptionwas_raised


def test_descriptor_to_qr_fragements():
    # test descriptor
    s = "wpkh([a42c6dd3]tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/0/*)#h6kd9udr"
    data = Data.from_str(s, network=bdk.Network.REGTEST)
    assert data.data_type == DataType.Descriptor
    assert isinstance(data.data, bdk.Descriptor)
    assert data.data.to_string_with_secret() == s

    ur_fragments = UnifiedEncoder.generate_fragments_for_qr(
        data, qr_export_type=QrExportTypes.ur, max_qr_size=100
    )
    assert ur_fragments == [
        "ur:crypto-output/1-2/lpadaocskicyioataxfmhdfhhdkgtaadmwtaaddlosaowkaxhdclaxeotbflaeneoxfpflweiotkonvthylocxpsjkambbgevodichflmdzowzcntlltaaaahdcxrkrsrdaavylncwfrhhlogahkfnbdmddyoy",
        "ur:crypto-output/2-2/lpaoaocskicyioataxfmhdfhvakpoxwmnnjofhryjsmnbgpmfhynpmcxndcmpdahtaadehoeadaeaoadamtaaddyotadlaaocyoxdwjnteaxaeattaaddyoeadlraewklawkaxaeaycywywfjpwkaebdbtclnl",
    ]


def test_multipath_descriptor_to_qr_fragements():
    # 2 descriptors in 2 lines  (coldcard style)
    s = "wpkh([0f056943/84'/1'/0']tpubDC7jGaaSE66Pn4dgtbAAstde4bCyhSUs4r3P8WhMVvPByvcRrzrwqSvpF9Ghx83Z1LfVugGRrSBko5UEKELCz9HoMv5qKmGq3fqnnbS5E9r/<0;1>/*)#86p2gdxy"

    data = Data.from_str(s, network=bdk.Network.REGTEST)

    ur_fragments = UnifiedEncoder.generate_fragments_for_qr(
        data, qr_export_type=QrExportTypes.ur, max_qr_size=100
    )
    assert ur_fragments == [
        "ur:bytes/1-2/lpadaocsnscytnktlesphdglhdnyktjojeisdehpdyiydyeceneseeeodleteedidlehdidldydihljyjokpidfyfxemimflhshsgufeenengdjteeieiojyidfpfpjkjyieiheeidfxkkisgugojkeejpeogdethgisgthfkogdfwkkkoiabsndvsvw",
        "ur:bytes/2-2/lpaoaocsnscytnktlesphdglgmjpknjpktjsgukojofgesfliskseteohtehgsiyhfkpioflgmjpgufwjejlecgofegrfegsfxknesfdjlgtkoecjsgrjnfljseoiyjsjtjtidguecfeesjpdlfndyfrehfmdldrdtcnetenjoeyioiekskkhpkiwpcl",
    ]
    bbqr_fragments = UnifiedEncoder.generate_fragments_for_qr(data, qr_export_type=QrExportTypes.bbqr)
    assert bbqr_fragments == [
        "B$ZU0100AXA5WCUCGAAABUEP5HA6UZNTJVZRJAO2GJIECHA2CQ63QTCHSKL2SU737LHJTWSKVQP3BAEGJEYAEFWWQCXADKB5Q53OIZ3X77Y3FDCR2OGGVHEXAO3627WI36MLXC3AJGHSLCVMTMEFGFJZRN5ML4RHU6HKT5SCHQYVX2FOA5CTVFS6FSMVGNKGIJ6RVOB7OJWUEZLU73L6WUGR2U2WOBRFCIOOCQJ7QHWWMZMZ5WXMZZ7FB4"
    ]
