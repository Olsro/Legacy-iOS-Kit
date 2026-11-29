"""Connected-device selection, automatic preparation and a single guided DFU."""
import hashlib
import json
from pathlib import Path
import plistlib
import re
import shlex
import shutil
import socket
import subprocess
import time
import uuid

from common import KIT, MODELS, STATE, SUPPORT_MESSAGE, dead_baseband, integer, profile, run, save, tools, version, target_paths
from device import query_recovery, same_hardware
from firmware import releases
from guided_inputs import tool
from rescue import has_checkm8_marker, has_pwned_ibss


def connected(product, ecid, udid=None):
    if ecid is None:raise ValueError('Connect a device and open olsn0w from the Restore menu')
    expected=integer(ecid)
    if udid and re.fullmatch('[0-9a-fA-F]{40}',udid):
        try:
            fields=plistlib.loads(run([tool('ideviceinfo'),'-u',udid,'-x'],timeout=15))
        except (RuntimeError,subprocess.TimeoutExpired):fields=None
        if fields is not None:
            board,chip,board_id=MODELS[product]
            if (fields['ProductType']!=product or int(fields['UniqueChipID'])!=expected
                    or fields['HardwareModel'].lower()!=board):
                raise ValueError('Connected device differs from the menu selection')
            return dict(product=product,ecid=expected,board=board,chip=chip,board_id=board_id,mode='Normal'),udid.lower()
    identity=query_recovery(expected)
    if identity['product']!=product:raise ValueError('Connected product differs from the menu selection')
    return identity,None


def support_reason(release):
    # This follows the implemented first-boot recipes, not an arbitrary ceiling.
    from system import SUPPORTED_MAJORS
    major=version(release)[0]
    if major in SUPPORTED_MAJORS:return None
    return 'first-boot integration is not implemented yet'


def choose(options, read=input, show=print):
    while True:
        for index,release in enumerate(options,1):
            reason=support_reason(release['version'])
            show(str(index)+'. iOS '+release['version']+' ('+release['buildid']+')'+
                 (' — unavailable: '+reason if reason else ''))
        show('0. Go Back')
        answer=read('Select a number or iOS version (for example 6.1.2): ').strip()
        if answer=='0':return None
        if answer.isdigit() and 1<=int(answer)<=len(options):
            selected=options[int(answer)-1]
        else:
            try:matches=[release for release in options if version(release['version'])==version(answer)]
            except ValueError:matches=[]
            if len(matches)!=1:
                show('Several builds match; select a number.' if matches else 'Choose a listed number or version.');continue
            selected=matches[0]
        if support_reason(selected['version']):
            show('This release cannot be restored with the current olsn0w recipes. No device changes made.');continue
        return selected


GIB=1024**3
SESSION_WORKSPACE=8*GIB


def firmware_requests(product, selected):
    """List each required product/build once, including auxiliary firmware."""
    from compact_cache import qualified_source
    source=qualified_source(profile(product)['cache_arch'])
    requested=[(product,selected['version'],selected['buildid']),
               (product,'8.4.1','12H321'),
               (source['product'],source['release'],source['build'])]
    from restore_environment import selected_build
    if selected_build(product,selected['version'])=='10B329':
        requested.append((product,'6.1.3','10B329'))
    return list(dict.fromkeys(requested))


def choose_ipsws(product, selected, read=input, show=print):
    from firmware import select_release, verify_ipsw
    show('Firmware files: enter an existing IPSW path for each release, or press Enter to use the cache/download automatically.')
    show('Paths may be pasted or dragged into the terminal. Ctrl+C cancels.')
    inputs={}
    for item_product,item_version,item_build in firmware_requests(product,selected):
        if item_product!=product:
            show('The '+item_product+' firmware supplies the shared bootstrap cache; your device keeps its own boot components.')
        while True:
            answer=read('IPSW for '+item_product+' / iOS '+item_version+' ('+item_build+'): ').strip()
            if not answer:break
            try:
                # Accept literal paths with spaces as well as shell-quoted or
                # escaped paths produced by terminal drag and drop.
                path=Path(answer).expanduser()
                if not path.is_file():
                    words=shlex.split(answer)
                    if len(words)!=1:raise ValueError('Enter one IPSW path')
                    path=Path(words[0]).expanduser()
                record=(selected if (item_product,item_build)==(product,selected['buildid']) else
                        select_release(releases(item_product),item_version,item_build))
                path,_,_=verify_ipsw(path,item_product,record)
            except (OSError,ValueError) as error:
                show('Cannot use this IPSW: '+str(error));continue
            inputs[item_product+'/'+item_build]=str(path)
            show('Using verified local IPSW: '+str(path))
            break
    return inputs


def preparation_space(product, selected, records_provider=releases, *, remove_setup_app=False,
                      verbose=False, ipsws=None):
    """Estimate the remaining peak from artifacts that are not cached yet."""
    from firmware import select_release
    records=[]
    for item_product,item_version,item_build in firmware_requests(product,selected):
        if (item_product,item_version,item_build)==(product,selected['version'],selected['buildid']):
            record=selected
        else:
            record=select_release(records_provider(item_product),item_version,item_build)
        records.append((item_product,record))
    permanent=0;extraction_scratch=0
    selected_firmware=None;selected_record=None
    for item_product,record in records:
        size=int(record['filesize'])
        ipsw=STATE/'ipsw'/(item_product+'_'+record['version']+'_'+record['buildid']+'_Restore.ipsw')
        firmware=STATE/'targets'/item_product/record['buildid']/'firmware'
        if not ipsw.is_file() and not (ipsws or {}).get(item_product+'/'+record['buildid']):
            permanent+=size
        if not (firmware/'manifest.json').is_file():
            # Root HFS images for these releases are at most about 1.3 times
            # their IPSW. The encrypted member also exists transiently while
            # it is being decoded, but is removed after verification.
            permanent+=(size*4+2)//3
            extraction_scratch=max(extraction_scratch,size)
        if (item_product,record['version'],record['buildid'])==(product,selected['version'],selected['buildid']):
            selected_firmware=firmware;selected_record=record
    _,system=target_paths(STATE/'targets'/product/selected['buildid'],
                          verbose=verbose,remove_setup_app=remove_setup_app)
    system=system/'manifest.json'
    if not system.is_file():
        root=selected_firmware/'rootfs.hfs'
        permanent+=root.stat().st_size if root.is_file() else (int(selected_record['filesize'])*4+2)//3
    return permanent+max(SESSION_WORKSPACE,extraction_scratch)


def check_space(required):
    STATE.mkdir(parents=True,exist_ok=True)
    free=shutil.disk_usage(STATE).free
    if free < required:
        need=(required+GIB-1)//GIB;available=free//GIB
        raise RuntimeError('Preparation needs about '+str(need)+' GiB for the files still missing and temporary images; '
                           +str(available)+' GiB is available. Free space and try again; no device was erased.')
    return required


def reusable_recipe(path, expected, checker, required=None):
    """Retain a reproducible cache only when its recipe is current."""
    path=Path(path)
    if not path.exists():return False
    report=checker(path)
    if (report.get('recipe_version')==expected and
            all(report.get(key)==value for key,value in (required or {}).items())):
        return True
    shutil.rmtree(path)
    return False


def prepare(session, release, show=print):
    from progress import LiveProgress
    with LiveProgress(show) as display:
        return _prepare(session,release,display)


def bootstrap_cache_firmware(product, base_firmware, extract_firmware, show=lambda _:None, *, ipsws=None):
    """Select the exact stock-cache donor used by the qualified recipe."""
    from compact_cache import qualified_source
    architecture=profile(product)['cache_arch']
    source=qualified_source(architecture)
    if product==source['product']:
        return base_firmware
    kind='iPad' if product.startswith('iPad') else 'device'
    show('Obtaining the qualified shared '+architecture+' bootstrap source; all '+kind+' boot components remain model-specific.')
    local=(ipsws or {}).get(source['product']+'/'+source['build'])
    kwargs={'ipsw':Path(local)} if local else {}
    firmware,_=extract_firmware(source['product'],source['release'],build=source['build'],**kwargs)
    return firmware


def _prepare(session, release, display):
    from progress import activity
    show=display.message
    from firmware import acquire, extract
    from bootchain import prepare as relay_prepare, RECIPE_VERSION as RELAY_RECIPE
    from system import prepare as system_prepare, RECIPE_VERSION as SYSTEM_RECIPE
    from restore import checked_manifest
    from rescue_prepare import prepare as rescue_prepare
    from provision import prepare as provision_prepare
    from bootstrap_assets import prepare as native_prepare
    from bootstrap import prepare as bootstrap_prepare
    from compact_cache import prepare as cache_prepare
    from hfs import HFS
    from guided_inputs import ticket, modem
    record=json.loads((session/'device.json').read_text());identity=record['identity'];product=identity['product']
    remove_setup_app=record.get('remove_setup_app',False)
    if type(remove_setup_app) is not bool:
        raise ValueError('Invalid guided Setup.app policy')
    verbose=record.get('verbose_boot',False)
    if type(verbose) is not bool:
        raise ValueError('Invalid guided verbose boot policy')
    ipsws=record.get('ipsws',{})
    def local(build, item_product=product):
        value=ipsws.get(item_product+'/'+build)
        return Path(value) if value else None
    required=preparation_space(product,release,remove_setup_app=remove_setup_app,
                               verbose=verbose,ipsws=ipsws)
    show('Disk space needed for the remaining preparation: about '+str((required+GIB-1)//GIB)+' GiB.')
    check_space(required)
    display.phase(1,'obtaining the signed base, selected firmware and Apple ticket. The device is not being erased yet.')
    with activity('obtaining the signed base, selected firmware and Apple ticket. The device is not being erased yet'):
        base_ipsw,keys,_,_=acquire(product,'8.4.1',local('12H321'),build='12H321')
        base_keys=session/'base-keys.json';save(base_keys,keys)
        ticket_file=ticket(identity,session/'ticket')
        baseband,baseband_manifest=modem(identity,session/'modem')
        firmware,_=extract(product,release['version'],local(release['buildid']),build=release['buildid'])
        base_firmware,_=extract(product,'8.4.1',base_ipsw,base_keys,'12H321')
        cache_firmware=bootstrap_cache_firmware(product,base_firmware,extract,show,ipsws=ipsws)
    display.phase(2,'preparing the selected system and boot relay.')
    with activity('preparing the selected system and boot relay'):
        from bootchain import target_bootargs
        relay,system=target_paths(firmware.parent,verbose=verbose,remove_setup_app=remove_setup_app)
        if not reusable_recipe(relay,RELAY_RECIPE,checked_manifest,
                               dict(bootargs=target_bootargs(verbose=verbose))):
            relay_prepare(firmware,verbose=verbose)
        relay_report=checked_manifest(relay)
        system_inputs=dict(relay_recipe_version=relay_report['recipe_version'],
                           relay_devicetree_sha256=relay_report['files']['devicetree'],
                           relay_binary_sha256=relay_report['files']['relay.bin'],
                           setup_customized=remove_setup_app)
        if not reusable_recipe(system,SYSTEM_RECIPE,checked_manifest,system_inputs):
            # Both caches are generated solely from verified firmware and
            # payload inputs. Rebuild an obsolete recipe in place so a safety
            # correction never requires manual cache surgery.
            system_prepare(firmware,relay,remove_setup_app=remove_setup_app)
    display.phase(3,'preparing the restore environment and compact bootstrap.')
    with activity('preparing the restore environment and compact bootstrap'):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        from restore_environment import selected_build
        environment=selected_build(product,release['version'])
        if environment=='10B329' and not profile(product).get('multipatch'):
            show('Preparing the native iOS 6 RAM writer for a single DFU workflow; the signed base remains iOS 8.4.1. This complete restore path still requires hardware validation.')
        rescue_prepare(session,base_ipsw,base_keys,port,environment_build=environment,
                       ram_ipsw=local('10B329'))
        serial=record.get('ram_udid') or hashlib.sha1(('olsn0w:'+str(identity['ecid'])).encode()).hexdigest()
        native=native_prepare(product,serial,session/'native')
        libraries=session/'libraries';(libraries/'usr/lib').mkdir(parents=True)
        source=(session/'bootstrap-libutil.dylib' if (session/'bootstrap-libutil.dylib').is_file()
                else None)
        library=(source.read_bytes() if source else HFS(session/'rescue-ram.hfs').read('/usr/lib/libutil.dylib'))
        (libraries/'usr/lib/libutil.dylib').write_bytes(library)
        architecture=profile(product)['cache_arch']
        cache_source=session/'stock-cache'
        cache_source.write_bytes(HFS(cache_firmware/'rootfs.hfs').read(
            '/System/Library/Caches/com.apple.dyld/dyld_shared_cache_'+architecture))
        cache=session/'compact-cache';cache_prepare(cache_source,cache,architecture)
        bootstrap=session/'bootstrap'
        bootstrap_kernel=base_firmware/(
            'Kernelcache.orig' if profile(product)['soc'].startswith('a5') else 'Kernelcache.img3')
        bootstrap_prepare(product,base_firmware,libraries,native,relay/'relay.bin',bootstrap_kernel,
                          cache,native/'root.hfs',native/'var.hfs',bootstrap)
        # Both cache inputs are reproducible; the verified bootstrap now contains them.
        cache_source.unlink();cache.unlink()
    display.phase(4,'preparing the temporary signed-base restoration.')
    with activity('preparing the temporary signed-base restoration'):
        bundle=session/'provision'
        provision_prepare(session,bundle,base_ipsw,base_keys)
    display.phase(5,'checking all prepared components before erasing.')
    with activity('checking all prepared components before erasing'):
        for path in (bundle,bootstrap,system,relay):checked_manifest(path)
        from provision_run import restore_arguments
        restore_arguments(identity,bundle/'base8.ipsw',ticket_file,baseband,baseband_manifest)
        plan=dict(session=session,bundle=bundle,bootstrap=bootstrap,system=system,relay=relay,
                  ticket=ticket_file,keys=base_keys,baseband=baseband,baseband_manifest=baseband_manifest)
        save(session/'guided-plan.json',{k:str(v) if v is not None else None for k,v in plan.items()})
        return plan


KDFU_ALTERNATIVE=('If the DFU exploit keeps failing on this computer and the device is jailbroken with OpenSSH, '
                  'enter kDFU instead: in Cydia, add Olsro.fr Repo (http://cydia.olsro.fr/personal/), install kDFU App, '
                  'then open it and enter kDFU. The DFU exploit is then skipped.')


def enter_dfu(identity, read=input, show=print):
    def ready():
        try:actual=query_recovery(identity['ecid'])
        except (RuntimeError,subprocess.TimeoutExpired):return False
        if not same_hardware(identity,actual):raise ValueError('DFU target differs from the selected device')
        if actual['mode']!='DFU':return False
        if profile(identity['product']).get('external_pwndfu'):
            result=subprocess.run([str(tools()/'irecovery'),'-i',hex(identity['ecid']),'-q'],
                                  capture_output=True,timeout=15)
            text=(result.stdout+result.stderr).decode(errors='replace')
            return result.returncode==0 and (has_checkm8_marker(text) or
                                            has_pwned_ibss(text, identity['product']))
        return True
    while not ready():
        show('Keep the selected device connected by USB. Prepared files are retained across every DFU attempt.')
        if profile(identity['product']).get('external_pwndfu'):
            show('Enter kDFU yourself on the jailbroken device using kDFU App or the Kit utility.')
            show('In Cydia, add Olsro.fr Repo: http://cydia.olsro.fr/personal/')
            show('Install kDFU App from this repo, then open the app and enter kDFU.')
            show('Alternatively, put the device in DFU, run the matching A5/A5X A5Mate profile, eject it cleanly with A, then reconnect it to this computer with PWND:[checkm8].')
            prompt='Press Enter once the kDFU or externally pwned DFU device is reconnected (Ctrl+C to cancel): '
        else:
            show('Hold Power + Home for 10 seconds, then release Power while continuing to hold Home for about 10 seconds. The screen must remain black.')
            show(KDFU_ALTERNATIVE)
            prompt='Press Enter once the device is in DFU or kDFU (Ctrl+C to cancel): '
        read(prompt)
        deadline=time.monotonic()+30
        detected=ready()
        while not detected and time.monotonic()<deadline:
            time.sleep(2)
            detected=ready()
        if detected:return
        show('Selected device was not detected in DFU. No erase started; try again with the same prepared files.')


def exit_selected_recovery(identity, command=run):
    """Rearm and start only the selected device; never prepare or erase it."""
    actual=query_recovery(identity['ecid'])
    if not same_hardware(identity,actual):
        raise ValueError('Recovery target differs from the selected device')
    if actual['mode']!='Recovery':
        raise ValueError('The selected device is not in Recovery mode')
    executable=tools()/'irecovery'
    for value in ('setenv auto-boot true','saveenv','reboot'):
        command([executable,'-i',hex(identity['ecid']),'-c',value],timeout=15)
    return dict(product=identity['product'],ecid=identity['ecid'],
                recovery_repaired=True,device_erased=False)


def menu(product,ecid,udid=None,refresh=False,read=input,show=print):
    identity,udid=connected(product,ecid,udid)
    show('\nolsn0w — '+product+' — connected in '+identity['mode'])
    if identity['mode']=='Recovery':
        show('The selected device can leave Recovery without firmware preparation or data erasure.')
        if read('Exit Recovery and start the installed system now? [y/N]: ').strip().lower() in ('y','yes'):
            result=exit_selected_recovery(identity)
            show('Normal boot rearmed. Keep the cable connected while the installed system starts.')
            return result
    selected=choose(releases(product,refresh),read,show)
    if selected is None:return
    from hacktiv8 import available as hacktiv8_available, requires_cellular_disable
    use_hacktiv8=hacktiv8_available(
        selected['version'], product, selected['buildid'])
    dead=dead_baseband(product)
    if dead:
        # Apple cannot activate a cellular device whose modem does not answer.
        show('dead-bb flag detected: the modem will not be flashed, collected or waited for.')
        show('Official activation is unavailable with a dead baseband. '+
             ('Hacktiv8 will be applied and Setup.app kept.' if use_hacktiv8 else
              'Hacktiv8 does not support this device/build; Setup.app will be removed.'))
        remove_setup_app=True
    else:
        show('Optional configuration: official activation will be skipped if enabled.')
        show('Apply Hacktiv8 while preserving Setup.app.'
             if use_hacktiv8 else
             'Hacktiv8 does not support this device/build. Setup.app can still be removed.')
        if use_hacktiv8 and requires_cellular_disable(selected['version'],product):
            show('Hacktiv8 on this iOS 8 cellular device disables the telephony service. Calls, SMS and cellular data will be unavailable; Wi-Fi remains available. Choose n to keep official activation and cellular service.')
    prompt=('Apply Hacktiv8 and keep Setup.app? [y/n]: ' if use_hacktiv8 else
            'Remove Setup.app and skip activation? [y/n]: ')
    while not dead:
        answer=read(prompt).strip().lower()
        if answer in ('y','yes','n','no'):
            remove_setup_app=answer in ('y','yes')
            break
        show('Please explicitly choose y or n.')
    while True:
        answer=read('Enable verbose boot on the restored iOS? [y/N]: ').strip().lower()
        if answer in ('','y','yes','n','no'):
            verbose=answer in ('y','yes')
            break
        show('Choose y or n, or press Enter to keep verbose boot disabled.')
    from prepared_session import find_plan
    plan=find_plan(identity,selected,remove_setup_app,show,state=STATE,verbose=verbose)
    if plan is None:
        ipsws=choose_ipsws(product,selected,read,show)
        session=STATE/'sessions'/str(uuid.uuid4());session.mkdir(parents=True,mode=0o700)
        record=dict(identity=identity,device_modified=False,state='selected',manage_usb_tunnel=True,
                    remove_setup_app=remove_setup_app,verbose_boot=verbose,ipsws=ipsws)
        if dead:record['dead_baseband']=True
        if udid:record['ram_udid']=udid
        save(session/'device.json',record)
        show('Preparing iOS '+selected['version']+' for '+product+'. Logs: '+str(session))
        plan=prepare(session,selected,show)
    setup_note=((' Hacktiv8 will be applied; Setup.app will be kept.' if use_hacktiv8 else
                 ' Setup.app will be removed.')+' Official activation will be skipped.'
                if remove_setup_app else '')
    boot_note=' Verbose boot: '+('enabled.' if verbose else 'disabled.')
    if dead:boot_note+=' Baseband: left untouched (dead-bb).'
    show('Ready: restore '+product+' to iOS '+selected['version']+'. This erases all data on this device.'+setup_note+boot_note)
    while True:
        answer=read('Continue with restoration? [y/n]: ').strip().lower()
        if answer in ('y','yes','n','no'):
            break
        show('Type y to erase and restore the device, or n to cancel and keep the prepared files.')
    if answer in ('n','no'):
        show('Cancelled. Prepared files retained; no device was erased.');return
    from provision_restore import run as restore
    from provision_run import DfuPreparationError
    while True:
        enter_dfu(identity,read,show)
        final_check=('Hacktiv8 activation and boot verification' if remove_setup_app and use_hacktiv8
                     else 'boot verification without activation' if remove_setup_app
                     else 'activation and boot verification')
        show('Restoration: signed 8.4.1 base → compact bootstrap → selected iOS → '+final_check+'.')
        show('Apple logos, a stationary progress bar and black-screen transitions can occur. Follow the status here and keep the cable connected; an error will be reported explicitly.')
        try:
            result=restore(**plan,erase=True,progress=show)
            break
        except DfuPreparationError as error:
            show('DFU exploit failed before any erase: '+str(error))
            show('All preparation is retained. Force-restart the device and re-enter DFU.')
            if profile(product).get('external_pwndfu'):
                show('Re-enter kDFU from the jailbroken system, or run the matching A5/A5X A5Mate profile before retrying.')
                prompt='Press Enter to retry with freshly pwned kDFU/A5Mate (Ctrl+C to cancel): '
            else:
                show('The Kit will retry the DFU exploit automatically on this computer.')
                show(KDFU_ALTERNATIVE)
                prompt='Press Enter once the device is back in DFU or kDFU (Ctrl+C to cancel): '
            read(prompt)
    if remove_setup_app:
        show('Restoration verified: iOS '+selected['version']+
             ('. Hacktiv8 activation verified; Setup.app preserved; official activation was intentionally skipped.'
              if use_hacktiv8 else '. Setup.app was removed before first boot; activation was intentionally skipped.'))
    else:
        show('Restoration verified: iOS '+selected['version']+'. Complete Setup Assistant on the device.')
    show(SUPPORT_MESSAGE)
    return result
