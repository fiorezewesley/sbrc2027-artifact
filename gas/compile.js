// usage: node compile.js <file.sol> <Contract> <evmVersion> <optimize 0|1> [runs]
const solc=require('solc'),fs=require('fs'),path=require('path');
const [f,name,evm,opt,runs]=process.argv.slice(2);
const input={language:'Solidity',sources:{[path.basename(f)]:{content:fs.readFileSync(f,'utf8')}},
 settings:{optimizer:{enabled:opt==='1',runs:parseInt(runs||'200')},evmVersion:evm,
 outputSelection:{'*':{'*':['abi','evm.bytecode.object','evm.deployedBytecode.object']}}}};
const out=JSON.parse(solc.compile(JSON.stringify(input)));
(out.errors||[]).filter(e=>e.severity==='error').forEach(e=>{console.error(e.formattedMessage);process.exit(1)});
const c=out.contracts[path.basename(f)][name];
process.stdout.write(JSON.stringify({abi:c.abi,bytecode:'0x'+c.evm.bytecode.object,deployed:'0x'+c.evm.deployedBytecode.object}));
