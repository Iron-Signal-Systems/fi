// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the File Intelligence (FI)
// Source Review License, Version 1.0, found in the repository root LICENSE file.

//go:build windows

package usnbroker

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"

	"github.com/Iron-Signal-Systems/fi/go/internal/serverbaseline"
	"github.com/Iron-Signal-Systems/fi/go/internal/usncapture"
	"github.com/Iron-Signal-Systems/fi/go/internal/volumecoverage"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/auditpolicy"
	"github.com/Iron-Signal-Systems/fi/go/internal/windows/usnraw"
	"golang.org/x/sys/windows"
)

const (
	CollectorServiceName = "FICollector"
	GovernedCollectorServiceName = "FIGovernedRootCollector"
	HelperServiceName    = "FIUSNReader"
 IndependentUSNEngineServiceName = "FIUSNEngine"
 IndependentSecurityEngineServiceName = "FISecurityEngine"

	pipeAccessDuplex          = 0x00000003
	fileFlagFirstPipeInstance = 0x00080000
	pipeRejectRemoteClients   = 0x00000008
	pipeBufferSize            = 64 * 1024
	pipeMaxInstances          = 33
	pipeMaxActiveClients      = pipeMaxInstances - 1
)

var (
	advapi32                       = windows.NewLazySystemDLL("advapi32.dll")
	procImpersonateNamedPipeClient = advapi32.NewProc("ImpersonateNamedPipeClient")
)

type authoritySnapshot struct {
	governedRoots []string
	volumes       []string
	serverSources map[string]serverbaseline.Source
    serverStateRoots map[string]string // immutable, installed bounded placement
    configuredAuditWitness func()(string,error)
}

// FI v1 raw-journal authority is the verified local NTFS source inventory,
// NOT the governed-root list. The latter is exclusively for object/root work.
// The privileged broker still authenticates the FICollector service SID and
// rejects volumes absent from the captured host source inventory.
func newAuthoritySnapshot(governedRoots []string, hostSources []volumecoverage.Source) (authoritySnapshot, error) {
	if len(governedRoots) == 0 {
		return authoritySnapshot{}, errors.New("at least one FI governed root is required")
	}
	if len(hostSources) == 0 {
		return authoritySnapshot{}, errors.New("FI native NTFS source inventory is empty")
	}
	value := authoritySnapshot{
		governedRoots: make([]string, 0, len(governedRoots)),
		volumes: make([]string, 0, len(hostSources)),
		serverSources: make(map[string]serverbaseline.Source,len(hostSources)),
	}
	seenDrives := make(map[string]struct{},len(hostSources))
	seenScopes := make(map[string]struct{},len(hostSources))
	for _,source := range hostSources {
		// Independent scope/identity check: even if a caller mistakenly
		// supplies a hand-built plan, never admit a fabricated raw source.
		verifiedScope, scopeErr := usncapture.VolumeCaptureScopeID(source.VolumeIdentity)
		if scopeErr != nil || verifiedScope != source.CaptureScopeID {
			return authoritySnapshot{}, fmt.Errorf(
				"FI NTFS source scope/identity conflict: supplied=%q verified=%q: %v",
				source.CaptureScopeID, verifiedScope, scopeErr)
		}
		if source.CaptureScopeID == "" || source.RepresentativeRoot == "" {
			return authoritySnapshot{}, errors.New("FI native NTFS source has no scope or mount root")
		}
		if _,duplicate := seenScopes[source.CaptureScopeID]; duplicate {
			return authoritySnapshot{}, fmt.Errorf("FI native NTFS source scope %q appears more than once",source.CaptureScopeID)
		}
		seenScopes[source.CaptureScopeID] = struct{}{}
		drive,err := usnraw.DriveForRoot(source.RepresentativeRoot)
		if err != nil {
			return authoritySnapshot{}, fmt.Errorf("FI NTFS host source %s is not readable using the privileged volume broker: %w",
				source.CaptureScopeID,err)
		}
		// The raw NTFS broker opens a drive-letter DEVICE, not a mounted-folder
		// alias. Never authorize the containing drive using a mounted folder.
		if !strings.EqualFold(source.RepresentativeRoot,drive+":\\") {
			return authoritySnapshot{}, fmt.Errorf("FI NTFS source %s is mounted at %q, not an independently addressable raw drive root",
				source.CaptureScopeID,source.RepresentativeRoot)
		}
		if _,duplicate:=seenDrives[drive];duplicate{
			return authoritySnapshot{},fmt.Errorf("multiple native NTFS source identities claim drive %s",drive)
		}
		seenDrives[drive]=struct{}{}
		value.volumes=append(value.volumes,drive)
		value.serverSources[strings.ToUpper(drive)]=serverbaseline.Source{
		 CaptureScopeID:source.CaptureScopeID,VolumeIdentity:source.VolumeIdentity,
		 Root:source.RepresentativeRoot,
		}
	}
	seenRoots:=make(map[string]bool,len(governedRoots))
	for _,root:=range governedRoots {
		normalized:=normalizedGovernedRoot(root)
		if strings.TrimSpace(normalized)=="" {
			return authoritySnapshot{},errors.New("FI governed root is empty")
		}
		if seenRoots[strings.ToLower(normalized)] {
			return authoritySnapshot{},fmt.Errorf("duplicate FI governed root %q",root)
		}
		seenRoots[strings.ToLower(normalized)]=true
		drive,err:=usnraw.DriveForRoot(root)
		if err!=nil{return authoritySnapshot{},fmt.Errorf("FI governed-root volume %q: %w",root,err)}
		if _,ok:=seenDrives[drive];!ok{
			return authoritySnapshot{},fmt.Errorf("FI governed root %q is outside the verified local NTFS host source inventory",root)
		}
		value.governedRoots=append(value.governedRoots,normalized)
	}
	return value,nil
}

// ValidateNativeSourceAuthority is a read-only pre-SCM-Running gate.
// It never creates a journal, updates custody or authorizes new paths.
func ValidateNativeSourceAuthority(governedRoots []string,hostSources []volumecoverage.Source) error {
	_,err:=newAuthoritySnapshot(governedRoots,hostSources)
	return err
}

func (value authoritySnapshot) allowsGovernedRoot(governedRoot string) bool {
	requested := normalizedGovernedRoot(governedRoot)
	for _, configuredRoot := range value.governedRoots {
		if strings.EqualFold(configuredRoot, requested) {
			return true
		}
	}
	return false
}

func (value authoritySnapshot) allowsVolume(governedRoot string) (bool, error) {
	requestedDrive, err := usnraw.DriveForRoot(governedRoot)
	if err != nil {
		return false, err
	}

	for _, configuredDrive := range value.volumes {
		if strings.EqualFold(configuredDrive, requestedDrive) {
			return true, nil
		}
	}
	return false, nil
}

// Serve accepts local FICollector requests until ctx is canceled. Every client
// must carry the FICollector service SID; ordinary processes using the same
// account do not satisfy that check. Governed-root authority is captured once
// at FIUSNReader startup and is not reloaded while the service is running.
func Serve(ctx context.Context, governedRoots []string, hostSources []volumecoverage.Source, stateRoot string, independent ...bool) error {
 return ServeReady(ctx,governedRoots,hostSources,stateRoot,nil,independent...)
}

// ServeReady signals native listener admission only after the exact role
// descriptor has been constructed and the exclusive first pipe exists.
func ServeReady(ctx context.Context, governedRoots []string, hostSources []volumecoverage.Source, stateRoot string, ready func(), independent ...bool) error {
 return serveReady(ctx,governedRoots,hostSources,stateRoot,nil,ready,independent...)
}

// ServeReadyWithStateRoots is the bounded installed runtime entry point.
// Routes must be derived from the trusted configuration/native inventory,
// never a pipe request. There is no legacy root fallback in this mode.
func ServeReadyWithStateRoots(ctx context.Context, governedRoots []string, hostSources []volumecoverage.Source, stateRoots map[string]string, ready func()) error {
 if stateRoots==nil{return errors.New("FI bounded broker requires volume-local state roots")}
 return serveReady(ctx,governedRoots,hostSources,"",stateRoots,ready,true,true)
}

// ServeReadyWithConfiguredAudit provides one fixed, read-only native witness
// operation on the already authenticated bounded USN broker.
func ServeReadyWithConfiguredAudit(ctx context.Context,governedRoots []string,hostSources []volumecoverage.Source,stateRoots map[string]string,ready func(),witness func()(string,error))error{
 if stateRoots==nil||witness==nil{return errors.New("FI bounded configured audit broker requires fixed witness authority")}
 return serveReadyInternal(ctx,governedRoots,hostSources,"",stateRoots,ready,witness,true,true)
}

func serveReady(ctx context.Context, governedRoots []string, hostSources []volumecoverage.Source, stateRoot string, stateRoots map[string]string, ready func(), independent ...bool) error {
 return serveReadyInternal(ctx,governedRoots,hostSources,stateRoot,stateRoots,ready,nil,independent...)
}

func serveReadyInternal(ctx context.Context, governedRoots []string, hostSources []volumecoverage.Source, stateRoot string, stateRoots map[string]string, ready func(), auditWitness func()(string,error), independent ...bool) error {
 if len(independent)>2{return errors.New("FI broker ambiguous mode")}
 separate:=len(independent)>=1&&independent[0]
 four:=len(independent)==2&&independent[1]
 if four&&!separate{return errors.New("FI Security broker requires independent custody")}
	if ctx == nil {
		ctx = context.Background()
	}

	if stateRoot==""&&stateRoots==nil{return errors.New("FI privileged server-baseline SACL auditing requires durable custody state root")}
	authority, err := newAuthoritySnapshot(governedRoots,hostSources)
	if err != nil {
		return err
	}
    if stateRoots!=nil {
        if err:=authority.bindServerStateRoots(stateRoots);err!=nil{return err}
    }
    if auditWitness!=nil{
        if stateRoots==nil||!four{return errors.New("FI configured audit witness requires bounded independent source")}
        authority.configuredAuditWitness=auditWitness
    }

	collectorSID, _, _, err := windows.LookupSID("", `NT SERVICE\`+CollectorServiceName)
	if err != nil {
		return fmt.Errorf("resolve FICollector service SID: %w", err)
	}
	helperSID, _, _, err := windows.LookupSID(
		"",
		`NT SERVICE\`+HelperServiceName,
	)
	if err != nil {
		return fmt.Errorf("resolve FIUSNReader service SID: %w", err)
	}

	governedSID, err := installedGovernedCollectorSID()
	if err != nil { return err }
 var sourceSID *windows.SID
 if separate{
  sourceSID,err=installedClientServiceSID(IndependentUSNEngineServiceName)
  if err!=nil{return err}
  if sourceSID==nil||governedSID==nil{return errors.New("FI independent broker requires registered USN engine and governed collector")}
 }
 var securitySID *windows.SID
 if four{
  securitySID,err=installedClientServiceSID(IndependentSecurityEngineServiceName)
  if err!=nil{return err}
  if securitySID==nil{return errors.New("FI four-producer broker requires registered Security engine")}
 }
 securityAttributes,err:=pipeSecurityAttributesForRoles(collectorSID,helperSID,governedSID,sourceSID,securitySID)
	if err != nil {
		return err
	}

	// Keep exclusive pipe-name ownership continuously: create the successor
	// listener BEFORE the accepted instance may be closed by its handler.
	// Thirty-two independently authenticated requests may run while the next
	// instance is reserved as the listener. This accommodates both eight-worker
	// baselines and concurrent USN/audit requests without the old 15-client cap. A connected, not-yet-dispatched
	// listener still owns the pipe name when all handler slots are occupied.
	activeSlots := make(chan struct{}, pipeMaxActiveClients)
	var active sync.WaitGroup
	defer active.Wait()
	listener, err := createServerPipeWithFirstInstance(securityAttributes, true)
	if err != nil { return err }
    if ready!=nil{ready()}
	for {
		select {
		case <-ctx.Done():
			_ = windows.CloseHandle(listener)
			return nil
		case activeSlots <- struct{}{}:
		}
		if ctx.Err() != nil {
			_ = windows.CloseHandle(listener)
			<-activeSlots
			return nil
		}
		connectErr := windows.ConnectNamedPipe(listener, nil)
		if connectErr != nil && connectErr != windows.ERROR_PIPE_CONNECTED {
			_ = windows.CloseHandle(listener)
			<-activeSlots
			if ctx.Err() != nil { return nil }
			return fmt.Errorf("connect FI USN named pipe: %w", connectErr)
		}
		if ctx.Err() != nil {
			_ = windows.DisconnectNamedPipe(listener)
			_ = windows.CloseHandle(listener)
			<-activeSlots
			return nil
		}
		// This open succeeds while at most pipeMaxActiveClients-1 prior handlers
		// and the just-accepted connection exist (one slot was acquired above).
		// It never uses FILE_FLAG_FIRST_PIPE_INSTANCE a second time.
		nextListener, err := createServerPipeWithFirstInstance(securityAttributes, false)
		if err != nil {
			_ = windows.DisconnectNamedPipe(listener)
			_ = windows.CloseHandle(listener)
			<-activeSlots
			return fmt.Errorf("establish continuous FI USN listener: %w", err)
		}
		client := listener
		listener = nextListener
		active.Add(1)
		go func(client windows.Handle) {
			defer active.Done()
			defer func() { <-activeSlots }()
			connectionErr := handleConnectionWithRoles(client, collectorSID, authority, stateRoot, governedSID, sourceSID, separate,securitySID)
			if connectionErr == nil {
				_ = syscall.FlushFileBuffers(syscall.Handle(client))
			}
			_ = windows.DisconnectNamedPipe(client)
			_ = windows.CloseHandle(client)
		}(client)
	}
}

// Only an actual SCM registration can extend the pipe DACL. A missing
// service is expected during the staged transition; all other failures
// leave startup closed rather than guessing that a service is absent.
func installedGovernedCollectorSID() (*windows.SID,error) {
 return installedClientServiceSID(GovernedCollectorServiceName)
}
func installedClientServiceSID(serviceName string) (*windows.SID,error) {
    manager,err:=windows.OpenSCManager(nil,nil,windows.SC_MANAGER_CONNECT)
    if err!=nil{return nil,fmt.Errorf("open SCM for governed collector authority: %w",err)}
    defer windows.CloseServiceHandle(manager)
    name,err:=windows.UTF16PtrFromString(serviceName)
    if err!=nil{return nil,err}
    service,err:=windows.OpenService(manager,name,windows.SERVICE_QUERY_STATUS)
    if errors.Is(err,windows.ERROR_SERVICE_DOES_NOT_EXIST){return nil,nil}
    if err!=nil{return nil,fmt.Errorf("discover governed collector service authority: %w",err)}
    defer windows.CloseServiceHandle(service)
    sid,_,_,err:=windows.LookupSID("",`NT SERVICE\`+serviceName)
    if err!=nil{return nil,fmt.Errorf("resolve registered governed collector service SID: %w",err)}
    if sid==nil||!sid.IsValid(){return nil,errors.New("registered governed collector has invalid service SID")}
    return sid,nil
}

// Wake connects to the helper pipe so a service stop can release a blocking
// ConnectNamedPipe call. The server checks ctx immediately after the connection.
func Wake() {
	pipeUnits, err := windows.UTF16PtrFromString(PipePath)
	if err != nil {
		return
	}
	handle, err := windows.CreateFile(
		pipeUnits,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err == nil {
		_ = windows.CloseHandle(handle)
	}
}

func authorizeClient(handle windows.Handle, expectedSID *windows.SID, additional ...*windows.SID) (bool, error) {
	runtime.LockOSThread()
	reusable := true
	defer func() { if reusable { runtime.UnlockOSThread() } }()

	r1, _, callErr := procImpersonateNamedPipeClient.Call(uintptr(handle))
	if r1 == 0 {
		if callErr == nil || callErr == syscall.Errno(0) {
			return false, windows.ERROR_ACCESS_DENIED
		}
		return false, callErr
	}

	authorized, authErr := func() (bool, error) {
		var token windows.Token
		if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &token); err != nil {
			return false, err
		}
		defer token.Close()

		groups, err := token.GetTokenGroups()
		if err != nil {
			return false, err
		}
		for _, group := range groups.AllGroups() {
			if group.Sid == nil || group.Attributes&windows.SE_GROUP_ENABLED == 0 ||
				group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0 { continue }
			if expectedSID != nil && group.Sid.Equals(expectedSID) { return true, nil }
			for _, sid := range additional {
				if sid != nil && group.Sid.Equals(sid) { return true, nil }
			}
		}
		return false, nil
	}()

	revertErr := windows.RevertToSelf()
	if revertErr != nil {
		// The handler goroutine must exit without unlocking this contaminated
		// OS thread. Never return a client impersonation token to Go's pool.
		reusable = false
		return false, errors.Join(authErr, revertErr)
	}
	if authErr != nil { return false, authErr }
	return authorized, nil
}

func brokerContainment(value usnraw.ContainmentResult) (ContainmentResult, error) {
	switch value {
	case usnraw.ContainmentContained:
		return ContainmentContained, nil
	case usnraw.ContainmentOutside:
		return ContainmentOutside, nil
	case usnraw.ContainmentUnavailable:
		return ContainmentUnavailable, nil
	default:
		return 0, errors.New("invalid FIUSNReader containment result")
	}
}

func brokerJournal(value usnraw.Journal) Journal {
	return Journal{
		JournalID:       value.JournalID,
		FirstUSN:        value.FirstUSN,
		NextUSN:         value.NextUSN,
		LowestValidUSN:  value.LowestValidUSN,
		MaxUSN:          value.MaxUSN,
		MaximumSize:     value.MaximumSize,
		AllocationDelta: value.AllocationDelta,
	}
}

func createServerPipe(securityAttributes *windows.SecurityAttributes) (windows.Handle, error) {
	return createServerPipeWithFirstInstance(securityAttributes, true)
}

// The first instance asserts exclusive pipe-name ownership; later instances
// must not set FILE_FLAG_FIRST_PIPE_INSTANCE and must reuse the exact DACL.
func createServerPipeWithFirstInstance(securityAttributes *windows.SecurityAttributes, first bool) (windows.Handle, error) {
	pipeUnits, err := windows.UTF16PtrFromString(PipePath)
	if err != nil {
		return windows.InvalidHandle, err
	}
	mode := uint32(pipeAccessDuplex)
	if first { mode |= fileFlagFirstPipeInstance }
	handle, err := windows.CreateNamedPipe(
		pipeUnits,
		mode,
		pipeRejectRemoteClients,
		pipeMaxInstances,
		pipeBufferSize,
		pipeBufferSize,
		0,
		securityAttributes,
	)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("create FI USN named pipe: %w", err)
	}
	return handle, nil
}

func handleConnection(
	handle windows.Handle,
	collectorSID *windows.SID,
	authority authoritySnapshot,
	stateRoot string,
	governedSID ...*windows.SID,
) error {
 var governed *windows.SID
 if len(governedSID)>1{return errors.New("FI broker ambiguous governed identity")}
 if len(governedSID)==1{governed=governedSID[0]}
 return handleConnectionWithRoles(handle,collectorSID,authority,stateRoot,governed,nil,false)
}

func handleConnectionWithRoles(handle windows.Handle,collectorSID *windows.SID,authority authoritySnapshot,stateRoot string,governedSID,sourceSID *windows.SID,separate bool,security ...*windows.SID)error{
	stream := handleIO{handle: handle}

	// ImpersonateNamedPipeClient uses the security context of the last message
	// read from the pipe. Read the bounded request before impersonating, then
	// authenticate the connected client before performing any privileged work.
	value, err := readRequest(stream)
	if err != nil {
		return writeFailure(stream, err)
	}

 permitted:=brokerOperationSIDs(value.Operation,collectorSID,governedSID,sourceSID,separate,security...)
 authorized, err := authorizeClient(handle,nil,permitted...)
	if err != nil {
		return writeFailure(stream, fmt.Errorf("authenticate FICollector pipe client: %w", err))
	}
	if !authorized {
		return writeFailureCode(stream, uint32(windows.ERROR_ACCESS_DENIED), "authorized FI service SID is required for this operation")
	}

	switch value.Operation {
    case operationConfiguredAuditWitness:
        if authority.configuredAuditWitness==nil{return writeFailure(stream,errors.New("FI configured audit witness not admitted"))}
        witness,err:=authority.configuredAuditWitness()
        if err!=nil{return writeFailure(stream,err)}
        if !validConfiguredAuditWitness(witness){return writeFailure(stream,errors.New("FI configured audit witness invalid"))}
        return writeResponse(stream,response{Data:[]byte(witness)})
	case operationAuditPolicy:
		// The Collector service SID is already authenticated above. The request
		// contains no parameters; only four fixed policy flags can be returned.
		observations, err := auditpolicy.QueryRequired()
		if err != nil {
			return writeFailure(stream, err)
		}
		if len(observations) != 4 {
			return writeFailure(stream, errors.New("FI audit-policy contract must contain four subcategories"))
		}
		data := make([]byte, 4*len(observations))
		for i, observation := range observations {
			binary.LittleEndian.PutUint32(data[i*4:(i+1)*4], observation.Flags)
		}
		return writeResponse(stream, response{Data: data})

	case operationQuery:
		allowed, err := authority.allowsVolume(value.GovernedRoot)
		if err != nil {
			return writeFailure(stream, err)
		}
		if !allowed {
			return writeFailureCode(stream, uint32(windows.ERROR_ACCESS_DENIED), "requested volume is not configured for FI")
		}

		journal, err := usnraw.Query(value.GovernedRoot)
		if err != nil {
			return writeFailure(stream, err)
		}
		return writeResponse(stream, response{Journal: brokerJournal(journal)})

	case operationRead:
		allowed, err := authority.allowsVolume(value.GovernedRoot)
		if err != nil {
			return writeFailure(stream, err)
		}
		if !allowed {
			return writeFailureCode(stream, uint32(windows.ERROR_ACCESS_DENIED), "requested volume is not configured for FI")
		}

		journal, data, err := usnraw.Read(value.GovernedRoot, value.StartUSN)
		if err != nil {
			return writeFailure(stream, err)
		}
		return writeResponse(stream, response{
			Journal: brokerJournal(journal),
			Data:    data,
		})

	case operationContainment:
		if !authority.allowsGovernedRoot(value.GovernedRoot) {
			return writeFailureCode(stream, uint32(windows.ERROR_ACCESS_DENIED), "requested governed root is not configured for FI")
		}

		containment, err := usnraw.CheckContainment(
			value.GovernedRoot,
			value.FileReferenceNumber,
			value.SequenceNumber,
		)
		if err != nil {
			return writeFailure(stream, err)
		}
		result, err := brokerContainment(containment)
		if err != nil {
			return writeFailure(stream, err)
		}
		return writeResponse(stream, response{Data: []byte{byte(result)}})

	case operationServerBaselineSACL:
		return serveServerBaselineSACL(stream,authority,stateRoot,value)

	case operationSACL:
		if !authority.allowsGovernedRoot(value.GovernedRoot) {
			return writeFailureCode(stream, uint32(windows.ERROR_ACCESS_DENIED), "requested governed root is not configured for FI")
		}

		data, err := usnraw.ReadSACL(
			value.GovernedRoot,
			value.FileReferenceNumber,
			value.SequenceNumber,
		)
		if err != nil {
			return writeFailure(stream, err)
		}
		if len(data) == 0 || len(data) > MaxSACLDescriptorBytes {
			return writeFailure(stream, errors.New("FIUSNReader SACL result exceeded the bounded descriptor contract"))
		}
		return writeResponse(stream, response{Data: data})

	default:
		return writeFailure(stream, errors.New("unsupported FI USN operation"))
	}
}

// Raw journal access is exclusively the independent source service's
// authority; server auditing and governed object work never confer it.
func brokerOperationSIDs(op uint16,server,governed,source *windows.SID,separate bool,security ...*windows.SID)[]*windows.SID{
 if len(security)>1{return nil}
 var sec *windows.SID
 if len(security)==1{sec=security[0]}
 if op==operationConfiguredAuditWitness{
  if !separate||sec==nil||!sec.IsValid()||source==nil||!source.IsValid(){return nil}
  return []*windows.SID{source}
 }
 if sec!=nil{
  if !separate||!sec.IsValid(){return nil}
  // No privilege is acquired merely because another producer uses the
  // same executable. Security receives fixed policy and governed SACL
  // read authority, never raw journal or server baseline mutation.
  if op==operationAuditPolicy{return []*windows.SID{sec}}
  if op==operationSACL{return []*windows.SID{governed,server,sec}}
  if op==operationContainment{return []*windows.SID{governed,source,sec}}
 }
 if !separate{
  if governedCollectorOperationAllowed(op){return []*windows.SID{server,governed}}
  return []*windows.SID{server}
 }
 switch op{
 case operationQuery,operationRead:return []*windows.SID{source}
 case operationAuditPolicy,operationServerBaselineSACL:return []*windows.SID{server}
 case operationSACL:return []*windows.SID{governed,server}
 case operationContainment:return []*windows.SID{governed,source}
 default:return nil
 }
}

// The dedicated governed collector may only obtain scoped object SACL and
// containment facts. It cannot read raw journals, query host audit policy,
// or exercise server-baseline privileged authority.
func governedCollectorOperationAllowed(operation uint16) bool {
	return operation == operationSACL || operation == operationContainment
}

func normalizedGovernedRoot(value string) string {
	value = strings.TrimRight(value, `\`)
	if len(value) == 2 && value[1] == ':' {
		value += `\`
	}
	return value
}

func pipeSecurityAttributes(
	collectorSID *windows.SID,
	helperSID *windows.SID,
	governedSID ...*windows.SID,
) (*windows.SecurityAttributes, error) {
 if len(governedSID)>1{return nil,errors.New("multiple governed collector identities")}
 return pipeSecurityAttributesForRoles(collectorSID,helperSID,governedSID...)
}
func pipeSecurityAttributesForRoles(collectorSID,helperSID *windows.SID,clients ...*windows.SID)(*windows.SecurityAttributes,error){
	if collectorSID == nil || !collectorSID.IsValid() {
		return nil, errors.New("valid FICollector service SID is required")
	}
	if helperSID == nil || !helperSID.IsValid() {
		return nil, errors.New("valid FIUSNReader service SID is required")
	}

	// The request handler enforces operation-specific service SID authority. FIUSNReader gets
	// pipe-connect access only so its SCM Stop/Shutdown path can wake a blocked
	// ConnectNamedPipe after cancellation.
	sddl := "D:P" +
		"(A;;GA;;;SY)" +
		"(A;;GA;;;BA)" +
		"(A;;GRGW;;;" + collectorSID.String() + ")" +
		"(A;;GRGW;;;" + helperSID.String() + ")"
 // Governed, USN source, and Security are distinct optional clients.
 // No additional or duplicate role may enter the pipe.
 if len(clients)>3{return nil,errors.New("too many FI broker role identities")}
 seen:=map[string]bool{collectorSID.String():true,helperSID.String():true}
 for _,sid:=range clients{
  if sid==nil{continue}
  if !sid.IsValid()||seen[sid.String()]{return nil,errors.New("FI broker requires distinct valid service SIDs")}
  seen[sid.String()]=true
  sddl+="(A;;GRGW;;;"+sid.String()+")"
 }
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("build FI USN pipe security descriptor: %w", err)
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}, nil
}

func writeFailure(writer handleIO, err error) error {
	return writeFailureCode(writer, windowsErrorCode(err), boundedError(err))
}

func writeFailureCode(writer handleIO, code uint32, message string) error {
	return writeResponse(writer, response{
		ErrorCode: code,
		Error:     message,
	})
}

func boundedError(err error) string {
	if err == nil {
		return "unspecified helper failure"
	}
	message := err.Error()
	if len(message) <= maxErrorBytes {
		return message
	}
	message = message[:maxErrorBytes]
	for len(message) > 0 && !utf8.ValidString(message) {
		message = message[:len(message)-1]
	}
	return message
}

func windowsErrorCode(err error) uint32 {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return uint32(errno)
	}
	return 0
}
