// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the FI Source Review License.

//go:build windows

package ficustody

// Explicit selection only; never infer the active layout from incidental
// directory presence. Installer and runtime must use the same selection.
func SelectedPoolInstallPlan(p BoundedPlacement,s IndependentWriterSIDs,shared bool)([]BoundedInstallObject,error){
 if shared{return SharedPoolInstallPlan(p,s)}
 return BoundedInstallPlan(p,s)
}
func VerifySelectedPoolInstalledPlacement(p BoundedPlacement,s IndependentWriterSIDs,guids map[string]string,shared bool)([]IndependentObjectWitness,error){
 if shared{return VerifySharedPoolInstalledPlacement(p,s,guids)}
 return VerifyBoundedInstalledPlacement(p,s,guids)
}
