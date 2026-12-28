import { Editor } from "https://esm.sh/@tiptap/core@2.11.5";
import StarterKit from "https://esm.sh/@tiptap/starter-kit@2.11.5";
import Underline from "https://esm.sh/@tiptap/extension-underline@2.11.5";
import Link from "https://esm.sh/@tiptap/extension-link@2.11.5";
import TextAlign from "https://esm.sh/@tiptap/extension-text-align@2.11.5";
import Color from "https://esm.sh/@tiptap/extension-color@2.11.5";
import Highlight from "https://esm.sh/@tiptap/extension-highlight@2.11.5";
import Superscript from "https://esm.sh/@tiptap/extension-superscript@2.11.5";
import Subscript from "https://esm.sh/@tiptap/extension-subscript@2.11.5";
import TextStyle from "https://esm.sh/@tiptap/extension-text-style@2.11.5";
import Table from "https://esm.sh/@tiptap/extension-table@2.11.5";
import TableRow from "https://esm.sh/@tiptap/extension-table-row@2.11.5";
import TableCell from "https://esm.sh/@tiptap/extension-table-cell@2.11.5";
import TableHeader from "https://esm.sh/@tiptap/extension-table-header@2.11.5";

const toolbar=document.getElementById("tiptap-toolbar");
const element=document.getElementById("tiptap-editor");
if(toolbar&&element){
  toolbar.innerHTML=`<button data-command="bold"><b>ব</b></button><button data-command="italic"><i>ই</i></button><button data-command="underline"><u>র</u></button><button data-command="strike">অবচ্ছেদন</button><button data-command="h2">শিরোনাম</button><button data-command="bulletList">তালিকা</button><button data-command="orderedList">ক্রমিক তালিকা</button><button data-command="blockquote">উদ্ধৃতি</button><button data-command="codeBlock">কোড</button><button data-command="link">লিংক</button><button data-command="table">টেবিল</button><button data-command="undo">পূর্বাবস্থা</button><button data-command="redo">পুনরায়</button>`;
  const editor=new Editor({
    element,
    extensions:[StarterKit,Underline,Link.configure({openOnClick:false}),TextAlign.configure({types:["heading","paragraph"]}),TextStyle,Color,Highlight,Subscript,Superscript,Table.configure({resizable:true}),TableRow,TableHeader,TableCell],
    content:"<p></p>",
    editorProps:{attributes:{class:"bengali-editor","aria-label":"প্রবন্ধের মূল লেখা"}}
  });
  const status=document.getElementById("save-status");
  let timer,dirty=false,articleId=null,version=1;
  const text=()=>editor.getText();
  const updateStats=()=>{
    const words=text().trim()?text().trim().split(/\s+/).length:0;
    document.getElementById("word-count").textContent=words;
    document.getElementById("reading-time").textContent=Math.max(1,Math.ceil(words/200)+" মিনিট");
  };
  const save=async()=>{
    dirty=false;
    if(status)status.textContent="সংরক্ষণ করা হচ্ছে...";
    const payload={title:document.getElementById("article-title").value,subtitle:document.getElementById("article-subtitle").value,excerpt:document.getElementById("article-excerpt").value,contentType:document.getElementById("content-type").value,contentJson:editor.getJSON(),contentHtml:editor.getHTML()};
    try{
      let response;
      if(!articleId){
        const csrf=document.querySelector('meta[name="csrf-token"]')?.content||"";
        response=await fetch("/api/v1/articles",{method:"POST",headers:{"Content-Type":"application/json","X-CSRF-Token":csrf},body:JSON.stringify(payload)});
      }else{
        const csrf=document.querySelector('meta[name="csrf-token"]')?.content||"";
        response=await fetch(`/api/v1/articles/${articleId}/autosave`,{method:"PATCH",headers:{"Content-Type":"application/json","X-CSRF-Token":csrf},body:JSON.stringify({...payload,expected:version})});
      }
      if(!response.ok)throw new Error(await response.text());
      const data=await response.json();
      articleId=articleId||data.id;
      version=data.version||version+1;
      if(status)status.textContent="সর্বশেষ সংরক্ষিত";
    }catch(error){dirty=true;if(status)status.textContent="সংরক্ষণ ব্যর্থ";console.error(error)}
  };
  editor.on("update",()=>{updateStats();dirty=true;if(status)status.textContent="পরিবর্তন সংরক্ষিত হয়নি";clearTimeout(timer);timer=setTimeout(save,1500)});
  document.getElementById("save-draft")?.addEventListener("click",save);
  window.addEventListener("beforeunload",e=>{if(dirty){e.preventDefault();e.returnValue=""}});
  toolbar.addEventListener("click",e=>{
    const button=e.target.closest("[data-command]");if(!button)return;
    const command=button.dataset.command;
    if(command==="bold")editor.chain().focus().toggleBold().run();
    if(command==="italic")editor.chain().focus().toggleItalic().run();
    if(command==="underline")editor.chain().focus().toggleUnderline().run();
    if(command==="strike")editor.chain().focus().toggleStrike().run();
    if(command==="h2")editor.chain().focus().toggleHeading({level:2}).run();
    if(command==="bulletList")editor.chain().focus().toggleBulletList().run();
    if(command==="orderedList")editor.chain().focus().toggleOrderedList().run();
    if(command==="blockquote")editor.chain().focus().toggleBlockquote().run();
    if(command==="codeBlock")editor.chain().focus().toggleCodeBlock().run();
    if(command==="link"){const url=prompt("লিংকের ঠিকানা");if(url)editor.chain().focus().extendMarkRange("link").setLink({href:url}).run()}
    if(command==="table")editor.chain().focus().insertTable({rows:3,cols:3,withHeaderRow:true}).run();
    if(command==="undo")editor.chain().focus().undo().run();
    if(command==="redo")editor.chain().focus().redo().run();
  });
  updateStats();
}
